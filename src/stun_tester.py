# -*- coding: utf-8 -*-
"""
STUN 服务器延迟测试工具 (Windows)
=================================
一次并发测试全部公开免费 STUN 服务器, 统计 RTT / 抖动 / 丢包, 输出延迟排名。

特点
----
* 纯标准库实现 RFC 5389/8489 STUN Binding Request, 不依赖第三方包
* GUI (Tkinter) + 命令行双模式, 支持打包成单文件 exe
* 多线程并发探测, 每个服务器多次采样取最小/平均/最大延迟
* 解析 XOR-MAPPED-ADDRESS, 显示你的公网 IP (可用于观察 NAT 出口)
* 导出 CSV (Excel 可直接打开) 和自带条形图的 HTML 报告
* 服务器列表可编辑 (servers.txt), 也可一键从网上更新

用法
----
    python stun_tester.py                       # 打开 GUI
    python stun_tester.py --cli                 # 命令行跑一轮并打印排名
    python stun_tester.py --cli --export-csv r.csv --export-html r.html
"""

import argparse
import csv
import html
import json
import os
import queue
import re
import socket
import struct
import sys
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

APP_NAME = "STUN 延迟测试工具"
APP_VERSION = "1.4"

# --------------------------------------------------------------------------
# STUN 协议常量
# --------------------------------------------------------------------------
MAGIC_COOKIE = 0x2112A442
MAGIC_BYTES = struct.pack("!I", MAGIC_COOKIE)

BINDING_REQUEST = 0x0001
BINDING_SUCCESS = 0x0101
BINDING_ERROR = 0x0111

ATTR_MAPPED_ADDRESS = 0x0001
ATTR_ERROR_CODE = 0x0009
ATTR_XOR_MAPPED_ADDRESS = 0x0020
ATTR_SOFTWARE = 0x8022


def build_binding_request(transaction_id: bytes) -> bytes:
    """构造 20 字节 STUN Binding Request。"""
    return struct.pack("!HHI12s", BINDING_REQUEST, 0, MAGIC_COOKIE, transaction_id)


def _decode_xor_address(value: bytes, transaction_id: bytes) -> Optional[Tuple[str, int]]:
    """解析 XOR-MAPPED-ADDRESS (0x0020)。

    布局: 1 字节保留(0x00) | 1 字节 Family | 2 字节 X-Port | 4/16 字节 X-Address
    """
    if len(value) < 8:
        return None
    family = value[1]
    xport = struct.unpack("!H", value[2:4])[0]
    port = xport ^ (MAGIC_COOKIE >> 16)
    if family == 0x01:  # IPv4
        raw = bytes(b ^ MAGIC_BYTES[i] for i, b in enumerate(value[4:8]))
        return socket.inet_ntop(socket.AF_INET, raw), port
    if family == 0x02:  # IPv6
        key = MAGIC_BYTES + transaction_id
        raw = bytes(value[4 + i] ^ key[i] for i in range(16))
        return socket.inet_ntop(socket.AF_INET6, raw), port
    return None


def _decode_mapped_address(value: bytes) -> Optional[Tuple[str, int]]:
    """解析老式 MAPPED-ADDRESS (0x0001): 保留字节 | Family | Port | Address。"""
    if len(value) < 8:
        return None
    family = value[1]
    port = struct.unpack("!H", value[2:4])[0]
    if family == 0x01:
        return socket.inet_ntop(socket.AF_INET, value[4:8]), port
    if family == 0x02:
        return socket.inet_ntop(socket.AF_INET6, value[4:20]), port
    return None


def parse_stun_response(data: bytes, transaction_id: bytes) -> dict:
    """从响应报文中提取公网地址与服务器软件标识。"""
    result = {"public_ip": None, "public_port": None, "software": None,
              "error": None, "type": None}
    if len(data) < 20:
        result["error"] = "响应过短 (%d 字节)" % len(data)
        return result
    mtype, length, cookie, tid = struct.unpack("!HHI12s", data[:20])
    result["type"] = mtype
    if cookie != MAGIC_COOKIE:
        result["error"] = "Magic Cookie 不匹配"
        return result
    if tid != transaction_id:
        result["error"] = "Transaction ID 不匹配"
        return result
    if mtype == BINDING_ERROR:
        result["error"] = "服务器返回 Binding Error"
        return result

    offset = 20
    end = min(len(data), 20 + length)
    while offset + 4 <= end:
        atype, alen = struct.unpack("!HH", data[offset:offset + 4])
        offset += 4
        value = data[offset:offset + alen]
        offset += alen
        pad = (4 - alen % 4) % 4
        offset += pad
        if atype == ATTR_XOR_MAPPED_ADDRESS:
            addr = _decode_xor_address(value, transaction_id)
            if addr:
                result["public_ip"], result["public_port"] = addr
        elif atype == ATTR_MAPPED_ADDRESS and result["public_ip"] is None:
            addr = _decode_mapped_address(value)
            if addr:
                result["public_ip"], result["public_port"] = addr
        elif atype == ATTR_SOFTWARE:
            try:
                result["software"] = value.decode("utf-8", "ignore")
            except Exception:
                pass
        elif atype == ATTR_ERROR_CODE:
            result["error"] = "服务器报告错误"
    return result


# --------------------------------------------------------------------------
# 域名解析 (可选走指定 DNS, 避开污染/劫持)
# --------------------------------------------------------------------------
DNS_CACHE = {}


DNS_TYPE_A = 1
DNS_TYPE_AAAA = 28


def _dns_build_query(host: str, qid: int, qtype: int = DNS_TYPE_A) -> bytes:
    """构造 DNS 查询报文。qtype: 1 = A, 28 = AAAA。"""
    parts = []
    for label in host.split("."):
        if label:
            parts.append(bytes([len(label)]) + label.encode("idna" if any(ord(c) > 127 for c in label) else "ascii"))
    qname = b"".join(parts) + b"\x00"
    header = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    return header + qname + struct.pack("!HH", qtype, 1)


def _dns_skip_name(data: bytes, offset: int) -> int:
    while offset < len(data):
        length = data[offset]
        if length == 0:
            return offset + 1
        if length & 0xC0 == 0xC0:  # 压缩指针
            return offset + 2
        offset += length + 1
    return offset


def _dns_resolve_via(host: str, dns_server: str, timeout: float = 3.0,
                     qtype: int = DNS_TYPE_A) -> List[str]:
    """向指定 DNS 服务器查询 A / AAAA 记录 (纯标准库实现)。

    qtype: DNS_TYPE_A (1) 只取 IPv4, DNS_TYPE_AAAA (28) 只取 IPv6。
    """
    qid = os.urandom(2)
    qid = int.from_bytes(qid, "big")
    query = _dns_build_query(host, qid, qtype)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(query, (dns_server, 53))
        data, _ = sock.recvfrom(2048)
    finally:
        try:
            sock.close()
        except OSError:
            pass

    if len(data) < 12:
        raise OSError("DNS 响应过短")
    rid, flags, qdcount, ancount = struct.unpack("!HHHH", data[:8])
    if rid != qid:
        raise OSError("DNS 事务 ID 不匹配")
    rcode = flags & 0x0F
    if rcode != 0:
        raise OSError("DNS 返回 rcode=%d" % rcode)

    offset = 12
    for _ in range(qdcount):
        offset = _dns_skip_name(data, offset) + 4

    want_len = 4 if qtype == DNS_TYPE_A else 16
    want_type = DNS_TYPE_A if qtype == DNS_TYPE_A else DNS_TYPE_AAAA
    ips: List[str] = []
    for _ in range(ancount):
        if offset + 10 > len(data):
            break
        offset = _dns_skip_name(data, offset)
        rtype, rclass, _ttl, rdlen = struct.unpack("!HHIH", data[offset:offset + 10])
        offset += 10
        rdata = data[offset:offset + rdlen]
        offset += rdlen
        if rtype == want_type and rclass == 1 and rdlen == want_len:
            if want_type == DNS_TYPE_A:
                ips.append(socket.inet_ntoa(rdata))               # A 记录
            else:
                ips.append(socket.inet_ntop(socket.AF_INET6, rdata))  # AAAA 记录
        elif rtype == 5 and rdlen and rdlen < 256:
            pass  # CNAME 忽略 (后面跟的 A/AAAA 记录仍会被收下)
    if not ips:
        raise OSError("DNS 无 %s 记录" % ("A" if want_type == DNS_TYPE_A else "AAAA"))
    return ips


def resolve_host(host: str, dns_servers: Optional[List[str]] = None,
                 timeout: float = 3.0,
                 stop_event: Optional[threading.Event] = None,
                 family: str = "all") -> Tuple[List[str], float]:
    """解析域名, 返回 (IP 列表, 耗时毫秒)。

    family: 'all' / 'ipv4' / 'ipv6' —— 控制返回哪种地址。
    dns_servers 为空则用系统解析。
    stop_event 置位时抛出 StopIteration, 让调用方能立刻放弃。
    """
    cache_key = (host, tuple(dns_servers or ()), family)
    if cache_key in DNS_CACHE:
        ips, ms = DNS_CACHE[cache_key]
        return list(ips), ms
    start = time.perf_counter()
    ips: List[str] = []
    # 指定通道时直接查对应记录类型: 仅 IPv4 -> A, 仅 IPv6 -> AAAA
    if family == "ipv6":
        qtypes = [DNS_TYPE_AAAA]
    elif family == "ipv4":
        qtypes = [DNS_TYPE_A]
    else:
        qtypes = [DNS_TYPE_A, DNS_TYPE_AAAA]  # 混合: 先 IPv4, 没有再 IPv6
    if dns_servers:
        for dns in dns_servers:
            if stop_event is not None and stop_event.is_set():
                raise StopIteration("cancelled")
            for qtype in qtypes:
                try:
                    ips = _dns_resolve_via(host, dns, timeout=timeout, qtype=qtype)
                    break
                except StopIteration:
                    raise
                except Exception:  # noqa: BLE001
                    continue
            if ips:
                break
    if not ips:
        if stop_event is not None and stop_event.is_set():
            raise StopIteration("cancelled")
        ips = _getaddrinfo_with_timeout(host, timeout=timeout, stop_event=stop_event)
    # 按地址族过滤
    if family != "all":
        want_len = 4 if family == "ipv4" else 16
        filtered = []
        for ip in ips:
            try:
                if ":" in ip:
                    inet = socket.inet_pton(socket.AF_INET6, ip)
                else:
                    inet = socket.inet_pton(socket.AF_INET, ip)
            except OSError:
                continue
            if len(inet) == want_len:
                filtered.append(ip)
        if not filtered:
            # 明确要求某个族却一个都没有 -> 直接报错, 不能悄悄退回另一个族
            raise socket.gaierror("没有 %s 记录" % ("AAAA" if family == "ipv6" else "A"))
        ips = filtered
    elapsed = (time.perf_counter() - start) * 1000
    DNS_CACHE[cache_key] = (ips, elapsed)
    return list(ips), elapsed


def _getaddrinfo_with_timeout(host: str, timeout: float = 3.0,
                              stop_event: Optional[threading.Event] = None) -> List[str]:
    """调用系统 getaddrinfo (同时取 A 和 AAAA), 但加上超时和取消检查。

    系统解析在 DNS 不可达时可能阻塞数秒, 且无法中断;
    这里放到辅助线程里跑, 主线程等待事件唤醒, 保证取消能及时生效,
    同时不引入轮询粒度导致的测量误差。
    """
    holder = {}
    done = threading.Event()

    def work():
        try:
            infos = socket.getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_DGRAM)
            seen = []
            for info in infos:
                ip = info[4][0]
                if ip not in seen:
                    seen.append(ip)
            # 系统返回的顺序按 RFC 6724 排 (有全局 IPv6 时 IPv6 在前),
            # 混合通道统一要 IPv4 优先, 这里主动排一下, 保证换个 DNS 测到的族一致
            seen.sort(key=lambda ip: 0 if ":" not in ip else 1)
            holder["ips"] = seen
        except Exception as exc:  # noqa: BLE001
            holder["error"] = exc
        finally:
            done.set()

    thread = threading.Thread(target=work, daemon=True)
    thread.start()
    deadline = time.perf_counter() + timeout
    while not done.wait(0.05):
        if stop_event is not None and stop_event.is_set():
            raise StopIteration("cancelled")
        if time.perf_counter() >= deadline:
            raise socket.gaierror("系统 DNS 解析超时 (%.1fs)" % timeout)
    if "error" in holder:
        raise holder["error"]
    if not holder.get("ips"):
        raise socket.gaierror("未解析到地址")
    return holder["ips"]


# --------------------------------------------------------------------------
# 服务器清单
# --------------------------------------------------------------------------
EMBEDDED_SERVERS = """
stun.jabbim.cz:3478
stun.voipconnect.com:3478
stun.dus.net:3478
stun.sipglobalphone.com:3478
stun.voztele.com:3478
stun.waterpolopalermo.it:3478
stun.sonetel.com:3478
stun.uabrides.com:3478
stun.stratusvideo.com:3478
stun.dunyatelekom.com:3478
stun.freecall.com:3478
stun.yesdates.com:3478
stun.teamfon.de:3478
stun.voipzoom.com:3478
stun.telviva.com:3478
stun.twt.it:3478
stun.next-gen.ro:3478
stun.peethultra.be:3478
stun.linphone.org:3478
stun.aa.net.uk:3478
stun.lineaencasa.com:3478
stun.liveo.fr:3478
stun.taxsee.com:3478
stun.voys.nl:3478
stun.pure-ip.com:3478
stun.oncloud7.ch:3478
stun.lowratevoip.com:3478
stun.hitv.com:3478
stun.hide.me:3478
stun.ru-brides.com:3478
stun.ppdi.com:3478
stun.intervoip.com:3478
stun.12voip.com:3478
stun.marcelproust.it:3478
stun.stochastix.de:3478
stun.zentauron.de:3478
stun.nonoh.net:3478
stun.splicecom.com:3478
stun.moonlight-stream.org:3478
stun.syrex.co.za:3478
stun.voipvoice.it:3478
stun.voipbusterpro.com:3478
stun.gntel.nl:3478
stun.ttmath.org:3478
stun.justvoip.com:3478
stun.vadacom.co.nz:3478
stun.dcalling.de:3478
stun.netgsm.com.tr:3478
stun.kanojo.de:3478
stun.poetamatusel.org:3478
stun.voipstunt.com:3478
stun.chatous.com:3478
stun.annatel.net:3478
stun.frozenmountain.com:3478
stun.siptrunk.com:3478
stun.wia.cz:3478
stun.lovense.com:3478
stun.voipbuster.com:3478
stun.1-voip.com:3478
stun.diallog.com:3478
stun.aaisp.co.uk:3478
stun.nanocosmos.de:3478
stun3.l.google.com:19302
stun.easyvoip.com:3478
stun.planetarium.com.br:3478
stun.ctafauni.it:3478
stun.alphacron.de:3478
stun.voipgate.com:3478
stun.freeswitch.org:3478
stun.finsterwalder.com:3478
stun.levigo.de:3478
stun.easybell.de:3478
stun.labs.net:3478
stun.nexxtmobile.de:3478
stun.leonde.org:3478
stun.siptraffic.com:3478
stun.fbsbx.com:3478
stun.ringostat.com:3478
stun.poivy.com:3478
stun.carlovizzini.it:3478
stun.wcoil.com:3478
stun.tula.nu:3478
stun.sacko.com.au:3478
stun.hoiio.com:3478
stun.linuxtrent.it:3478
relay.webwormhole.io:3478
stun.ipfire.org:3478
stun.t-online.de:3478
stun.localphone.com:3478
stun.nextcloud.com:443
stun.voipdiscount.com:3478
stun.voipfibre.com:3478
stun.arkh-edu.ru:3478
stun.thinkrosystem.com:3478
stun.bitburger.de:3478
stun.voipraider.com:3478
stun.voipblast.com:3478
stun.atagverwarming.nl:3478
stun.gmx.net:3478
stun.sparvoip.de:3478
stun.sipy.cz:3478
stun.stadtwerke-eutin.de:3478
stun.baltmannsweiler.de:3478
stun.komsa.de:3478
stun.voip.aebc.com:3478
stun.flashdance.cx:3478
stun.voztovoice.org:3478
stun.technosens.fr:3478
stun.neomedia.it:3478
stun.lleida.net:3478
stun.comrex.com:3478
stun.axialys.net:3478
stun.imafex.sk:3478
stun.autosystem.com:3478
stun.kotter.net:3478
stun.cheapvoip.com:3478
stun.qcol.net:3478
stun.healthtap.com:3478
stun.mixvoip.com:3478
stun.voipgrid.nl:3478
stun.freevoipdeal.com:3478
stun.crimeastar.net:3478
stun.voip.eutelia.it:3478
stun.solnet.ch:3478
stun.fitauto.ru:3478
stun.logic.ky:3478
stun.vomessen.de:3478
stun.1und1.de:3478
stun.westtel.ky:3478
stun.junet.se:3478
stun.dls.net:3478
stun.thebrassgroup.it:3478
stun.threema.ch:3478
stun.soho66.co.uk:3478
stun.nfon.net:3478
stun.ncic.com:3478
stun.totalcom.info:3478
stun.smsdiscount.com:3478
stun.sipnet.net:3478
stun.framasoft.org:3478
stun.ippi.fr:3478
stun.wtfismyip.com:3478
stun.business-isp.nl:3478
stun.cope.es:3478
stun.genymotion.com:3478
stun.voicetech.se:3478
stun.voipxs.nl:3478
stun.rolmail.net:3478
stun.peeters.com:3478
stun.simlar.org:3478
stun.signalwire.com:3478
stun.m-online.net:3478
stun.openvoip.it:3478
stun.vozelia.com:3478
stun.sipnet.ru:3478
stun.meetwife.com:3478
stun.graftlab.com:3478
stun.teliax.com:3478
stun.siplogin.de:3478
stun.myhowto.org:3478
stun.voipcheap.com:3478
stun.engineeredarts.co.uk:3478
stun.swrag.de:3478
stun.tel2.co.uk:3478
stun.epygi.com:3478
stun.verbo.be:3478
stun.goldfish.ie:3478
stun.zepter.ru:3478
stun.sipnet.com:3478
stun.vo.lu:3478
stun.webfreak.org:3478
stun.solcon.nl:3478
stun.geesthacht.de:3478
stun.cablenet-as.net:3478
stun.zadarma.com:3478
stun.myvoipapp.com:3478
stun.sipthor.net:3478
stun.irishvoip.com:3478
stun.sip.us:3478
stun.olimontel.it:3478
stun.gmx.de:3478
stun.futurasp.es:3478
stun.netappel.com:3478
stun.rynga.com:3478
stun.kaseya.com:3478
stun.voipwise.com:3478
stun.nexphone.ch:3478
stun.tel.lu:3478
stun.voippro.com:3478
stun.telnyx.com:3478
stun.bethesda.net:3478
stun.smslisto.com:3478
stun.acronis.com:3478
stun.ladridiricette.it:3478
stun.fairytel.at:3478
stun.skydrone.aero:3478
stun.callromania.ro:3478
stun.it1.hr:3478
stun.shadrinsk.net:3478
stun.powervoip.com:3478
stun.romancecompass.com:3478
stun.jumblo.com:3478
stun.halonet.pl:3478
stun.acrobits.cz:3478
stun.files.fm:3478
stun.alpirsbacher.de:3478
stun.godatenow.com:3478
stun.myvoiptraffic.com:3478
stun.gigaset.net:3478
stun.hicare.net:3478
stun.voicetrading.com:3478
stun.clickphone.ro:3478
stun.bridesbay.com:3478
stun1.l.google.com:19302
stun.radiojar.com:3478
stun.voipgain.com:3478
stun.uls.co.za:3478
stun.nextcloud.com:3478
stun4.l.google.com:19302
stun.vavadating.com:3478
stun.schlund.de:3478
stun.voipia.net:3478
stun.ukh.de:3478
stun.officinabit.com:3478
stun.babelforce.com:3478
stun.rockenstein.de:3478
stun.leucotron.com.br:3478
stun.hot-chilli.net:3478
stun.studio71.it:3478
stun.smartvoip.com:3478
stun.voipinfocenter.com:3478
stun.srce.hr:3478
stun.l.google.com:19302
stun.cellmail.com:3478
stun.sipdiscount.com:3478
stun.acquageraci.it:3478
stun.url.net.au:3478
stun.fathomvoice.com:3478
stun2.l.google.com:19302
stun.internetcalls.com:3478
stun.sonetel.net:3478
stun.webcalldirect.com:3478
stun.talkho.com:3478
stun.ippi.com:3478
stun.actionvoip.com:3478
stun.1cbit.ru:3478
stun.bernardoprovenzano.net:3478
stun.wemag.com:3478
stun.tichiamo.it:3478
stun.telbo.com:3478
stun.fmo.de:3478
"""

# --------------------------------------------------------------------------
# 字面地址条目 (IPv4 / IPv6)
#
# 这两批来自 pradt2/always-online-stun (MIT 协议) 的 valid_ipv4s.txt /
# valid_ipv6s.txt —— 那个项目每小时自动跑一遍, 留下来的都是当场实测能响应
# RFC5389 BINDING 请求的地址, 所以比手工查 DNS 得到的快照靠谱得多。
# 用它们是为了让「只测 IPv4」/「只测 IPv6」这两种单独模式有货可测。
# IP 可能会随 CDN 调度变化, 需要最新的话点「更新服务器列表」即可。
# IPv6 必须写成 [地址]:端口, 因为裸 IPv6 本身是合法字面量, 没法区分末尾那段是端口还是地址。
# --------------------------------------------------------------------------
EMBEDDED_IPV6_SERVERS = """\
[2001:bc8:711:1a3:dc00:ff:fece:82f5]:3478
[2600:3c00::f03c:91ff:fe73:50]:3478
[2a04:2100:0:100::53]:3478
[2a0a:4cc0:c1:f336::3]:3478
[240e:c2:1800:16:4000::18]:3478
[2607:5300:60:1f63:9876::acab]:3478
[2a01:4f8:1c1e:d769::1]:3478
[2a01:4f8:200:1053::2]:3478
[2001:4860:4864:5:8000::1]:19302
[2a03:8600::89]:3478
[2001:1538:1::224:74]:3478
[2a01:4f8:13b:39ce::2]:3478
[2a03:2880:f32e:9a:face:b00c:0:24d9]:3478
[2a02:f98:0:50:2ff:23ff:fe42:1b23]:3478
[2a05:d014:e18:e100:219b:3d24:59d4:62a7]:3478
[2001:678:b28::118]:3478
[2a01:4f8:1c1e:d769::1]:443
"""

EMBEDDED_IPV4_SERVERS = """\
91.213.98.54:3478
198.27.70.99:3478
51.68.112.203:3478
5.9.87.18:3478
157.90.156.59:3478
213.251.48.147:3478
194.169.214.30:3478
81.83.12.46:3478
13.59.93.103:3478
80.149.112.244:3478
5.161.52.174:3478
103.124.135.6:3478
193.22.119.20:3478
180.235.108.91:3478
81.162.64.162:3478
212.18.0.14:3478
77.72.169.212:3478
63.211.239.133:3478
62.72.83.10:3478
212.45.38.40:3478
217.119.210.45:3478
94.130.130.49:3478
178.33.166.29:3478
81.187.30.115:3478
188.123.97.201:3478
46.225.95.169:443
174.142.112.94:3478
34.74.124.204:3478
185.18.24.50:3478
193.22.2.248:3478
94.140.180.141:3478
66.51.128.11:3478
108.163.1.55:3478
136.243.59.79:3478
138.201.243.186:3478
212.25.7.87:3478
192.76.120.66:3478
23.21.199.62:3478
197.155.248.157:3478
217.0.0.249:3478
212.227.67.33:3478
82.113.193.63:3478
51.15.210.80:3478
77.237.51.83:3478
35.177.202.92:3478
204.197.144.2:3478
57.144.112.133:3478
154.73.34.4:3478
78.111.72.53:3478
137.74.112.113:3478
80.155.54.123:3478
24.204.48.11:3478
35.158.228.30:3478
216.144.89.2:3478
143.198.60.79:3478
208.78.217.118:3478
103.242.182.2:3478
188.40.18.246:3478
217.0.1.59:3478
81.3.27.44:3478
80.250.1.162:3478
81.82.206.117:3478
172.233.245.118:3478
54.197.117.0:3478
207.38.82.134:3478
77.240.55.188:3478
74.125.250.129:19302
88.86.102.51:3478
177.66.4.31:3478
192.172.233.145:3478
161.53.1.100:3478
188.40.203.74:3478
120.132.47.24:3478
5.161.57.75:3478
52.24.174.49:3478
91.198.51.140:3478
195.209.116.72:3478
44.230.252.214:3478
204.197.159.2:3478
34.195.177.19:3478
54.183.232.212:3478
185.112.247.26:3478
209.242.7.2:3478
51.83.201.84:3478
34.197.205.39:3478
195.254.254.20:3478
69.89.160.30:3478
193.16.148.245:3478
197.155.250.157:3478
85.197.87.182:3478
88.99.67.241:3478
88.218.220.40:3478
209.250.250.224:3478
108.163.134.186:3478
212.53.40.43:3478
77.72.169.210:3478
176.62.31.10:3478
34.24.160.209:3478
195.208.107.138:3478
194.140.246.192:3478
185.45.152.22:3478
77.72.169.211:3478
212.29.18.56:3478
81.173.115.217:3478
144.76.136.87:3478
193.22.17.97:3478
129.153.212.128:3478
195.145.93.141:3478
51.83.15.212:3478
212.53.40.40:3478
173.255.200.200:3478
52.52.70.85:3478
52.26.251.34:3478
66.110.73.74:3478
94.75.247.45:3478
34.206.168.53:3478
95.216.78.222:3478
52.76.91.67:3478
193.43.148.37:3478
34.193.110.91:3478
176.9.24.184:3478
213.140.209.236:3478
51.68.45.75:3478
217.146.224.74:3478
185.125.180.70:3478
194.149.74.158:3478
89.106.220.34:3478
91.212.41.85:3478
91.224.227.30:3478
193.182.111.151:3478
66.228.54.23:3478
65.17.128.101:3478
185.39.86.17:3478
85.93.219.114:3478
131.153.146.5:3478
203.56.114.226:3478
52.47.70.236:3478
46.225.95.169:3478
195.211.238.18:3478
54.173.127.164:3478
90.145.158.66:3478
109.68.96.189:3478
212.101.4.120:3478
203.56.112.226:3478
195.35.114.37:3478
91.205.60.185:3478
212.227.67.34:3478
139.5.164.39:3478
195.35.115.37:3478
159.195.62.252:3478
77.72.169.213:3478
209.251.63.76:3478
185.88.7.40:3478
3.78.237.53:3478
154.73.34.8:3478
217.0.1.57:3478
41.79.23.6:3478
83.125.8.45:3478
3.123.27.129:3478
85.17.88.164:3478
176.31.202.28:3478
91.122.224.102:3478
37.139.120.14:3478
109.235.234.65:3478
35.158.233.7:3478
199.4.110.11:3478
142.93.228.31:3478
45.15.102.34:3478
147.182.188.245:3478
217.0.0.251:3478
83.211.9.232:3478
"""

DEFAULT_STUN_PORT = 3478

# 公开 STUN 清单的主数据源: pradt2/always-online-stun (MIT 协议)
# 它每小时自动跑一遍, 清单里的服务器都是实测能响应 RFC5389 BINDING 请求的,
# 而且分成 域名 / IPv4 字面量 / IPv6 字面量 三个文件 —— 正好对上本工具的三类条目。
ONLINE_LIST_URLS = [
    "https://raw.githubusercontent.com/pradt2/always-online-stun/master/valid_hosts.txt",
    "https://raw.githubusercontent.com/pradt2/always-online-stun/master/valid_ipv4s.txt",
    "https://raw.githubusercontent.com/pradt2/always-online-stun/master/valid_ipv6s.txt",
]
# 备用源: 早期的 gist 清单 (只有域名, 很多条目已经下线)
LEGACY_LIST_URL = "https://gist.githubusercontent.com/mondain/b0ec1cf5f60ae726202e/raw/"


def filter_servers_by_kind(servers: List[Tuple[str, int]],
                           kind: str = "all") -> List[Tuple[str, int]]:
    """按服务器条目类型筛选。

    kind: 'all' / 'ipv4' / 'ipv6' / 'domain'
      · 'ipv4'  只保留字面 IPv4 地址
      · 'ipv6'  只保留字面 IPv6 地址
      · 'domain' 只保留域名 (域名可能同时有 A 和 AAAA 记录)
    """
    if kind in ("", "all"):
        return list(servers)
    return [(h, p) for h, p in servers if classify_host(h) == kind]


def count_by_kind(servers: List[Tuple[str, int]]) -> dict:
    """统计各类型服务器数量。"""
    counts = {"ipv4": 0, "ipv6": 0, "domain": 0}
    for host, _ in servers:
        counts[classify_host(host)] += 1
    return counts


def select_servers(servers: List[Tuple[str, int]], kind: str = "all",
                   family: str = "all") -> Tuple[List[Tuple[str, int]], int]:
    """按「条目类型 + 连接通道」挑出要测的服务器。

    kind:   'all' / 'ipv4' / 'ipv6' / 'domain'  —— 挑哪些条目 (字面 IP 还是域名)
    family: 'all' / 'ipv4' / 'ipv6'             —— 用哪种协议通道去连
              'all'   域名优先 A 记录, 没有 A 才用 AAAA; 字面地址按自身族
              'ipv4'  域名强制走 A 记录; IPv6 字面量条目跳过
              'ipv6'  域名强制走 AAAA 记录; IPv4 字面量条目跳过

    返回 (要测的列表, 因通道不匹配被跳过的条数)。
    """
    picked: List[Tuple[str, int]] = []
    skipped = 0
    for host, port in servers:
        entry_kind = classify_host(host)
        if kind not in ("", "all") and entry_kind != kind:
            continue
        if family == "ipv4" and entry_kind == "ipv6":
            skipped += 1
            continue
        if family == "ipv6" and entry_kind == "ipv4":
            skipped += 1
            continue
        picked.append((host, port))
    return picked, skipped


def app_dir() -> str:
    """程序所在目录 (兼容 PyInstaller 打包后的 exe)。"""
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


def _is_ipv6_literal(text: str) -> bool:
    """判断字符串是否是合法的 IPv6 字面地址。"""
    try:
        socket.inet_pton(socket.AF_INET6, text)
        return True
    except OSError:
        return False


# 主机名标签: 字母数字开头结尾, 中间可含连字符和下划线
_HOST_LABEL_RE = re.compile(r"^[A-Za-z0-9_]([A-Za-z0-9_-]*[A-Za-z0-9_])?$")

# 粘贴时常见的协议头 (长的写前面, 否则 "stun:" 会先把 "stun://" 截断)
_URL_SCHEMES = ("stuns://", "stun://", "udp://", "https://", "http://",
                 "stuns:", "stun:", "udp:")


def _valid_hostname(host: str) -> bool:
    """校验域名格式。

    只接受 ASCII 标签 (中文域名请用 punycode), 拒绝带空格/斜杠/冒号之类的东西。
    """
    if not host or len(host) > 253:
        return False
    text = host[:-1] if host.endswith(".") else host
    if not text:
        return False
    for label in text.split("."):
        if not label or len(label) > 63:
            return False
        if not _HOST_LABEL_RE.match(label):
            return False
    return True


def _clean_server_line(line: str) -> str:
    """把一行里常见的粘贴噪音去掉。

    · 去掉行内注释 (# 之后)
    · 去掉 URL 协议头 (https:// / stun: / udp:// ...)
    · 去掉行尾的逗号分号
    """
    text = line.strip()
    if not text or text.startswith("#"):
        return ""
    if "#" in text:
        text = text.split("#", 1)[0].strip()
    if not text:
        return ""
    lowered = text.lower()
    for scheme in _URL_SCHEMES:
        if lowered.startswith(scheme):
            text = text[len(scheme):].strip()
            lowered = text.lower()
            break
    return text.rstrip(" ,;、").strip()


def split_server_tokens(text: str) -> List[str]:
    """把一段可能塞了多个地址的文本拆成一个个候选条目。

    换行 / 空格 / 制表符 / 逗号 / 分号 都算分隔符 —— 从网页上复制下来的一堆地址
    经常是空格或逗号分隔的, 不拆开的话整行会被当成一个主机名, 结果永远 DNS 失败。
    """
    out = []
    for chunk in re.split(r"[\s,;、]+", text or ""):
        chunk = chunk.strip()
        if chunk:
            out.append(chunk)
    return out


def parse_server_line(line: str) -> Optional[Tuple[str, int]]:
    """解析一行服务器定义。

    支持的写法:
        example.com:3478          域名 + 端口
        1.2.3.4:3478              IPv4 + 端口
        [2001:db8::1]:3478        IPv6 + 端口 (带方括号, 推荐)
        2001:db8::1:3478          IPv6 + 端口 (不带方括号, 端口取最后一段)
        example.com               域名, 端口默认 3478
        2001:db8::1               IPv6, 端口默认 3478
        stun:example.com:3478     带 stun: 前缀
        https://example.com:3478  URL 形式 (协议头会自动剥掉)

    解析不出来时返回 None —— 宁可明确判为无效, 也不要生成一个垃圾主机名
    去 DNS 解析 (那样会变成「保存成功但永远测不出延迟」, 极难排查)。
    """
    line = _clean_server_line(line)
    if not line:
        return None

    # 方括号写法: [ipv6]:port
    if line.startswith("["):
        end = line.find("]")
        if end < 0:
            return None
        host = line[1:end].strip()
        rest = line[end + 1:]
        if rest.startswith(":") and rest[1:].strip().isdigit():
            port_num = int(rest[1:].strip())
        else:
            port_num = DEFAULT_STUN_PORT
        if not host or not (0 < port_num < 65536):
            return None
        if classify_host(host) == "domain" and not _valid_hostname(host):
            return None
        return host, port_num

    # 普通写法: 先判断整串是不是合法 IPv6。
    # 注意这会牺牲 "IPv6不带方括号 + 端口" 的写法 (如 2001:db8::1:3478),
    # 因为它本身就是合法 IPv6 字面量, 无法区分端口和地址末段。
    # 需要带端口的 IPv6 请用方括号写法: [2001:db8::1]:3478
    if line.count(":") >= 2 and _is_ipv6_literal(line):
        return line.strip(), DEFAULT_STUN_PORT

    # 用最后一个冒号切分
    host = line
    port_num = DEFAULT_STUN_PORT
    if ":" in line:
        head, _, tail = line.rpartition(":")
        tail = tail.strip()
        if tail.isdigit() and 0 < int(tail) < 65536:
            host = head.strip()
            port_num = int(tail)
        else:
            # 端口不是合法数字 -> 整串当作主机名 (后面会校验, 通常判为无效)
            host = line.strip()

    if not host or not (0 < port_num < 65536):
        return None
    # 去掉可能残留的方括号
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    # 关键校验: 域名必须真的是域名, 不能是带空格/冒号/斜杠的垃圾串
    if classify_host(host) == "domain" and not _valid_hostname(host):
        return None
    return host, port_num


def classify_host(host: str) -> str:
    """判断服务器地址类型: 'ipv4' / 'ipv6' / 'domain'。"""
    text = host.strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    # 纯 IPv4 (用 inet_pton 严格判断, 避免把 1.2.3.4 当域名)
    try:
        socket.inet_pton(socket.AF_INET, text)
        return "ipv4"
    except OSError:
        pass
    # 合法 IPv6 -> ipv6
    if _is_ipv6_literal(text):
        return "ipv6"
    return "domain"


def scan_server_text(text: str) -> Tuple[List[Tuple[str, int]], List[str]]:
    """把一段文本解析成 (有效条目, 无法识别的片段)。

    一行里塞了多个地址 (空格/逗号分隔, 从网页复制下来常见) 时会自动拆开;
    认不出来的片段原样返回, 让界面能明确告诉用户「这几条没参与测试」。
    """
    entries: List[Tuple[str, int]] = []
    bad: List[str] = []
    seen = set()

    def add(item):
        if item and item not in seen:
            seen.add(item)
            entries.append(item)

    for raw_line in (text or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        item = parse_server_line(line)
        if item:
            add(item)
            continue
        # 整行认不出来 -> 拆成一个个词再试 (一行里可能有多个地址)
        leftover = []
        for token in split_server_tokens(_clean_server_line(line)):
            sub = parse_server_line(token)
            if sub:
                add(sub)
            else:
                leftover.append(token)
        if leftover:
            bad.extend(leftover)
    return entries, bad


def load_servers_report(path: Optional[str] = None,
                        write_default: bool = True
                        ) -> Tuple[List[Tuple[str, int]], List[str]]:
    """读取服务器列表, 返回 (有效条目, 无法识别的片段)。"""
    target = path or os.path.join(app_dir(), "servers.txt")
    lines: List[str] = []
    existed = os.path.isfile(target)
    if existed:
        try:
            with open(target, "r", encoding="utf-8-sig", errors="ignore") as fh:
                lines = fh.read().splitlines()
        except OSError:
            lines = []
    elif write_default:
        try:
            with open(target, "w", encoding="utf-8") as fh:
                fh.write("# STUN 服务器清单, 每行一个 host:port, 可自由增删\n")
                fh.write(EMBEDDED_SERVERS.strip() + "\n")
            lines = EMBEDDED_SERVERS.strip().splitlines()
        except OSError:
            lines = EMBEDDED_SERVERS.strip().splitlines()
    else:
        lines = EMBEDDED_SERVERS.strip().splitlines()

    servers, bad = scan_server_text("\n".join(lines))
    # 合并内置的字面地址条目。
    # 内置那批是「只测 IPv4 / 只测 IPv6」这两种单独模式的测试素材,
    # 所以每次都补上 (去重); 想去掉就改源码里的 EMBEDDED_IPV4/IPV6_SERVERS。
    have = set(servers)
    extra, _ = scan_server_text(EMBEDDED_IPV6_SERVERS + "\n" + EMBEDDED_IPV4_SERVERS)
    for item in extra:
        if item not in have:
            have.add(item)
            servers.append(item)
    return servers, bad


def load_servers(path: Optional[str] = None, write_default: bool = True) -> List[Tuple[str, int]]:
    """读取服务器列表; 未指定路径时用程序目录下的 servers.txt, 不存在则写入内置清单。

    旧版本生成的 servers.txt 里一条字面地址都没有, 这里会自动合并内置的
    IPv4 / IPv6 字面量条目 (只合并进内存里的列表, 不改动用户文件)。
    """
    return load_servers_report(path, write_default)[0]


def format_server_line(host: str, port: int) -> str:
    """把服务器写成清单里的一行。IPv6 必须带方括号, 否则端口会被当成地址末段。"""
    if _is_ipv6_literal(host):
        return "[%s]:%d" % (host, port)
    return "%s:%d" % (host, port)


def write_servers_file(path: str, servers: List[Tuple[str, int]], header: str = "") -> int:
    """写服务器清单文件, 并保证 IPv4 / IPv6 字面量条目不会因为更新列表而丢失。

    返回实际写入的条数。
    """
    lines: List[str] = []
    seen = set()
    for host, port in servers:
        key = (host, port)
        if key in seen:
            continue
        seen.add(key)
        lines.append(format_server_line(host, port))
    parsed = []
    for line in lines:
        item = parse_server_line(line)
        if item:
            parsed.append(item)
    have = set(parsed)
    for extra in (EMBEDDED_IPV6_SERVERS, EMBEDDED_IPV4_SERVERS):
        for line in extra.strip().splitlines():
            item = parse_server_line(line)
            if item and item not in have:
                have.add(item)
                lines.append(line)
    with open(path, "w", encoding="utf-8") as fh:
        if header:
            fh.write(header + "\n")
        fh.write("\n".join(lines) + "\n")
    return len(lines)


def _local_proxy_alive(host: str = "127.0.0.1", port: int = 7890,
                       timeout: float = 0.4) -> bool:
    """快速探测本机常见代理端口是否在监听 (0.4 秒超时, 连不上就当没有)。"""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _http_get_text(url: str, timeout: int = 40) -> str:
    """下载文本, 自动尝试直连与本机常见代理 (大陆网络直连 raw.githubusercontent 会被重置)。

    代理顺序: 本机代理(如果端口在监听) → 环境变量代理 → 直连。
    直连在大陆经常是被重置而不是立刻失败, 所以给它一个短超时, 别让用户干等。
    代理链路偶尔会读到一半卡住, 所以每个通道都重试几次。
    """
    proxies = []
    if _local_proxy_alive():
        proxies.append(("http://127.0.0.1:7890", 2, timeout))
    env_proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
    if env_proxy:
        proxies.append((env_proxy, 2, timeout))
    proxies.append((None, 1, min(timeout, 12)))   # 直连放最后兜底

    last_err = None
    for proxy, retries, attempt_timeout in proxies:
        for _ in range(retries):
            try:
                handlers = []
                if proxy:
                    handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
                else:
                    handlers.append(urllib.request.ProxyHandler({}))
                opener = urllib.request.build_opener(*handlers)
                opener.addheaders = [("User-Agent", "Mozilla/5.0 stun-tester")]
                with opener.open(url, timeout=attempt_timeout) as resp:
                    return resp.read().decode("utf-8", "ignore")
            except Exception as exc:  # noqa: BLE001
                last_err = exc
    raise RuntimeError("下载失败: %s" % last_err)


def fetch_online_list(timeout: int = 40) -> List[Tuple[str, int]]:
    """从网上抓取公开 STUN 列表。

    主源是 pradt2/always-online-stun (每小时校验, 分域名/IPv4/IPv6 三个文件);
    抓不到就退回早期的 gist 清单。
    """
    servers: List[Tuple[str, int]] = []
    seen = set()

    def add_lines(raw: str) -> None:
        for line in raw.splitlines():
            item = parse_server_line(line)
            if item and item not in seen:
                seen.add(item)
                servers.append(item)

    for url in ONLINE_LIST_URLS:
        try:
            add_lines(_http_get_text(url, timeout=timeout))
        except Exception:  # noqa: BLE001
            continue
    if servers:
        return servers
    add_lines(_http_get_text(LEGACY_LIST_URL, timeout=timeout))
    if not servers:
        raise RuntimeError("下载失败: 清单为空")
    return servers


# --------------------------------------------------------------------------
# 探测逻辑
# --------------------------------------------------------------------------
@dataclass
class StunResult:
    host: str
    port: int
    resolved_ip: str = ""
    dns_ms: float = 0.0
    rtts: List[float] = field(default_factory=list)
    attempts: int = 0
    family: str = ""       # 实际使用的地址族: ipv4 / ipv6
    host_kind: str = ""    # 服务器条目类型: ipv4 / ipv6 / domain
    public_ip: str = ""
    public_port: int = 0
    software: str = ""
    status: str = "超时"
    error: str = ""

    @property
    def ok(self) -> bool:
        return bool(self.rtts)

    @property
    def min_ms(self) -> float:
        return min(self.rtts) if self.rtts else 0.0

    @property
    def avg_ms(self) -> float:
        return sum(self.rtts) / len(self.rtts) if self.rtts else 0.0

    @property
    def max_ms(self) -> float:
        return max(self.rtts) if self.rtts else 0.0

    @property
    def jitter_ms(self) -> float:
        if len(self.rtts) < 2:
            return 0.0
        mean = self.avg_ms
        var = sum((x - mean) ** 2 for x in self.rtts) / len(self.rtts)
        return var ** 0.5

    @property
    def loss_pct(self) -> float:
        """丢包率: 未收到响应的采样占比。"""
        if not self.attempts:
            return 100.0
        return 100.0 * (self.attempts - len(self.rtts)) / self.attempts


def result_type_label(r) -> str:
    """结果条目的类型标签: IPv4 / IPv6 / 域名→IPv4 / 域名→IPv6。"""
    kind = r.host_kind or classify_host(r.host)
    if kind == "ipv4":
        return "IPv4"
    if kind == "ipv6":
        return "IPv6"
    if r.family == "ipv6":
        return "域名→IPv6"
    if r.family == "ipv4":
        return "域名→IPv4"
    return "域名"


def probe_server(host: str, port: int, timeout: float = 2.0, samples: int = 3,
                interval: float = 0.15, stop_event: Optional[threading.Event] = None,
                dns_servers: Optional[List[str]] = None,
                family: str = "all") -> StunResult:
    """对单个 STUN 服务器做一次完整探测 (解析 + 多次采样)。

    family: 'all' / 'ipv4' / 'ipv6' —— 指定用哪种地址探测。
      · 字面 IP (1.2.3.4 / 2001:db8::1): 直接按自身地址族探测
      · 域名: 按 family 解析对应记录; 'all' 时优先 IPv4, 没有则用 IPv6
    stop_event 被置位时, 会尽快放弃剩余采样并返回。
    """
    result = StunResult(host=host, port=port)
    kind = classify_host(host)

    def cancelled() -> bool:
        return stop_event is not None and stop_event.is_set()

    if cancelled():
        result.status = "已取消"
        return result

    # 字面地址的族是写死的, 通道对不上就没法测 (正常流程里已在选服务器时过滤掉)
    if kind == "ipv6" and family == "ipv4":
        result.status = "跳过"
        result.error = "IPv6 地址, 当前是 IPv4 通道"
        return result
    if kind == "ipv4" and family == "ipv6":
        result.status = "跳过"
        result.error = "IPv4 地址, 当前是 IPv6 通道"
        return result

    # --- 确定要用的地址 ---
    target_ip = ""
    use_family = family
    if kind == "ipv4":
        target_ip, use_family = host, "ipv4"
    elif kind == "ipv6":
        target_ip, use_family = host, "ipv6"
    else:
        try:
            ips, dns_ms = resolve_host(host, dns_servers, stop_event=stop_event,
                                       family=family)
        except StopIteration:
            result.status = "已取消"
            return result
        except Exception as exc:  # noqa: BLE001
            if cancelled():
                result.status = "已取消"
                return result
            result.status = "DNS失败"
            result.error = str(exc)
            return result
        result.dns_ms = dns_ms
        if not ips:
            result.status = "DNS失败"
            result.error = "没有 %s 记录" % ("AAAA" if family == "ipv6" else "A")
            return result
        target_ip = ips[0]
        use_family = "ipv6" if ":" in target_ip else "ipv4"

    result.resolved_ip = target_ip
    result.family = use_family
    result.host_kind = kind

    af = socket.AF_INET6 if use_family == "ipv6" else socket.AF_INET
    sock = None
    try:
        sock = socket.socket(af, socket.SOCK_DGRAM)
        # 用短超时轮询接收, 保证取消信号能被及时察觉
        sock.settimeout(min(0.25, timeout))
        for i in range(samples):
            if cancelled():
                result.status = "已取消"
                break
            tid = os.urandom(12)
            packet = build_binding_request(tid)
            start = time.perf_counter()
            deadline = start + timeout
            data = None
            result.attempts += 1
            try:
                if af == socket.AF_INET6:
                    # IPv6 需要 4 元组地址 (host, port, flowinfo, scopeid)
                    sock.sendto(packet, (result.resolved_ip, port, 0, 0))
                else:
                    sock.sendto(packet, (result.resolved_ip, port))
            except OSError as exc:
                result.error = str(exc)
                break
            # 只发一次包, 短超时轮询接收, 保证取消信号能及时被察觉。
            # 注意: 上一轮迟到的响应可能仍留在缓冲区, 必须循环收取到
            # 事务 ID 匹配的那一个, 否则会误把过期响应当成本轮结果。
            while True:
                if cancelled():
                    break
                try:
                    raw, _ = sock.recvfrom(2048)
                except socket.timeout:
                    if time.perf_counter() >= deadline:
                        break  # 本次采样超时
                    continue
                except OSError as exc:
                    result.error = str(exc)
                    break
                if len(raw) >= 20 and raw[0:2] == b"\x01\x01" and raw[4:8] == MAGIC_BYTES \
                        and raw[8:20] == tid:
                    data = raw
                    break
                # 事务 ID 不匹配: 是上一轮的迟到响应, 丢弃后继续等本轮的
            if cancelled():
                result.status = "已取消"
                break
            if data is None:
                continue  # 这次没等到, 算一次丢包
            elapsed = (time.perf_counter() - start) * 1000
            info = parse_stun_response(data, tid)
            if info.get("public_ip"):
                result.public_ip = info["public_ip"]
                result.public_port = info.get("public_port") or 0
            if info.get("software"):
                result.software = info["software"]
            if info.get("error"):
                result.error = info["error"]
                continue
            result.rtts.append(elapsed)
            if i < samples - 1:
                # 睡眠也拆成小段, 保证能及时响应取消
                slept = 0.0
                while slept < interval:
                    if cancelled():
                        break
                    time.sleep(min(0.05, interval - slept))
                    slept += 0.05
                if cancelled():
                    result.status = "已取消"
                    break
    except OSError as exc:
        result.error = str(exc)
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    if result.status == "已取消":
        return result
    if result.rtts:
        result.status = "正常"
    elif result.error:
        result.status = "失败"
    else:
        result.status = "超时"
    return result


def run_all(servers: List[Tuple[str, int]], timeout: float = 2.0, samples: int = 3,
            interval: float = 0.15, workers: int = 64,
            stop_event: Optional[threading.Event] = None,
            dns_servers: Optional[List[str]] = None,
            family: str = "all",
            on_result=None) -> List[StunResult]:
    """并发测试所有服务器, 返回按延迟排序的结果列表。

    family: 'all' / 'ipv4' / 'ipv6' —— 传给每个探测任务。
    任务采用「按需领取」模式: 每个工作线程从共享队列里取下一个目标。
    这样一旦 stop_event 置位, 队列里剩余任务会被直接丢弃, 不再逐个跑完。
    """
    results: List[StunResult] = []
    total = len(servers)
    if total == 0:
        return results

    task_queue = queue.Queue()
    for item in servers:
        task_queue.put(item)

    def worker():
        while True:
            if stop_event is not None and stop_event.is_set():
                return
            try:
                host, port = task_queue.get_nowait()
            except queue.Empty:
                return
            try:
                res = probe_server(host, port, timeout=timeout, samples=samples,
                                   interval=interval, stop_event=stop_event,
                                   dns_servers=dns_servers, family=family)
            except Exception as exc:  # noqa: BLE001
                res = StunResult(host=host, port=port, status="失败", error=str(exc))
            if on_result:
                try:
                    on_result(res)
                except Exception:  # noqa: BLE001
                    pass
            if res.status != "已取消":
                results.append(res)

    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futures = [pool.submit(worker) for _ in range(max(1, workers))]
        for fut in as_completed(futures):
            try:
                fut.result()
            except Exception:  # noqa: BLE001
                pass
    results.sort(key=lambda r: (not r.ok, r.avg_ms))
    return results


# --------------------------------------------------------------------------
# 导出
# --------------------------------------------------------------------------
CSV_HEADER = ["排名", "服务器", "类型", "解析IP", "状态", "最小延迟(ms)", "平均延迟(ms)",
              "最大延迟(ms)", "抖动(ms)", "丢包率(%)", "DNS耗时(ms)", "公网IP", "公网端口",
              "服务器标识", "错误信息"]


def export_csv(path: str, results: List[StunResult]) -> None:
    with open(path, "w", newline="", encoding="utf-8-sig") as fh:
        writer = csv.writer(fh)
        writer.writerow(CSV_HEADER)
        for idx, r in enumerate(results, 1):
            writer.writerow([
                idx if r.ok else "", format_server_line(r.host, r.port),
                result_type_label(r), r.resolved_ip, r.status,
                round(r.min_ms, 2) if r.ok else "", round(r.avg_ms, 2) if r.ok else "",
                round(r.max_ms, 2) if r.ok else "", round(r.jitter_ms, 2) if r.ok else "",
                round(r.loss_pct, 1) if r.ok else "",
                round(r.dns_ms, 2), r.public_ip, r.public_port, r.software, r.error,
            ])


def export_html(path: str, results: List[StunResult], meta: dict) -> None:
    ok_list = [r for r in results if r.ok]
    top = ok_list[:20]
    max_ms = max((r.avg_ms for r in top), default=1.0) or 1.0
    rows = []
    for idx, r in enumerate(results, 1):
        if r.ok:
            width = max(1.0, min(100.0, r.avg_ms / max_ms * 100.0))
            bar = ('<div class="bar"><span style="width:%.1f%%"></span></div>' % width)
            delay = "%.1f" % r.avg_ms
            cls = "ok"
            if r.loss_pct >= 50:
                cls = "lossy"
        else:
            bar = '<div class="bar dead"><span style="width:100%%"></span></div>'
            delay = "-"
            cls = "dead"
        loss_txt = ("%.0f%%" % r.loss_pct) if r.ok else "-"
        rows.append(
            "<tr class='%s'><td class='rank'>%s</td><td>%s</td><td>%s</td><td>%s</td>"
            "<td class='num'>%s</td><td class='num'>%s</td><td class='num'>%s</td>"
            "<td class='num'>%s</td><td class='num'>%s</td><td class='num'>%s</td>"
            "<td class='barcell'>%s</td>"
            "<td>%s</td><td class='small'>%s</td></tr>" % (
                cls, idx if r.ok else "-", html.escape(format_server_line(r.host, r.port)),
                html.escape(result_type_label(r)),
                html.escape(r.resolved_ip or "-"), delay,
                "%.1f" % r.min_ms if r.ok else "-",
                "%.1f" % r.max_ms if r.ok else "-",
                "%.1f" % r.jitter_ms if r.ok else "-",
                loss_txt,
                "%.0f" % r.dns_ms,
                bar, html.escape(r.public_ip or "-"),
                html.escape((r.error or "")[:60]),
            ))

    pub_ips = sorted({r.public_ip for r in ok_list if r.public_ip})
    pub_text = ", ".join(pub_ips) if pub_ips else "未知"

    doc = """<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<title>STUN 服务器延迟排名报告</title>
<style>
 *{box-sizing:border-box}
 body{margin:0;padding:28px;background:#0f1216;color:#e6e9ef;
      font-family:"Microsoft YaHei","Segoe UI",system-ui,sans-serif}
 h1{margin:0 0 6px;font-size:22px}
 .meta{color:#8b94a3;font-size:13px;margin-bottom:18px;line-height:1.8}
 .meta b{color:#e6e9ef}
 .cards{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:20px}
 .card{background:#161b22;border:1px solid #232a33;border-radius:10px;padding:12px 16px;min-width:140px}
 .card .k{color:#8b94a3;font-size:12px}
 .card .v{font-size:20px;font-weight:600;margin-top:4px}
 table{width:100%;border-collapse:collapse;background:#12161b;border-radius:10px;overflow:hidden}
 th,td{padding:8px 10px;font-size:13px;text-align:left;border-bottom:1px solid #1e242c}
 th{background:#1a2029;color:#9aa4b2;font-weight:600;position:sticky;top:0}
 tr.dead td{color:#5c6470}
 tr.lossy td{color:#e5534b}
 td.num{text-align:right;font-variant-numeric:tabular-nums}
 td.rank{color:#f0b429;font-weight:600}
 .bar{background:#1e242c;border-radius:4px;height:9px;min-width:140px;overflow:hidden}
 .bar span{display:block;height:100%;background:linear-gradient(90deg,#2d9cdb,#48c78e)}
 .bar.dead span{background:#2a2f37}
 td.small{color:#7c8593;font-size:12px}
 .warn{background:#2b1f16;border:1px solid #6b4423;border-radius:8px;padding:10px 14px;
       margin-bottom:16px;color:#f0b429;font-size:13px}
 .foot{margin-top:16px;color:#6b7480;font-size:12px}
</style></head><body>
<h1>STUN 服务器延迟排名</h1>
<div class="meta">
 生成时间: <b>{{when}}</b> &nbsp;|&nbsp; 本机: <b>{{host}}</b> &nbsp;|&nbsp;
 采样次数: <b>{{samples}}</b> &nbsp;|&nbsp; 超时: <b>{{timeout}} s</b> &nbsp;|&nbsp;
 并发: <b>{{workers}}</b> &nbsp;|&nbsp; DNS: <b>{{dns}}</b> &nbsp;|&nbsp;
 测试模式: <b>{{mode}}</b><br>
 探测到的公网出口 IP: <b>{{pubip}}</b>
</div>
{{warn}}
<div class="cards">
 <div class="card"><div class="k">测试总数</div><div class="v">{{total}}</div></div>
 <div class="card"><div class="k">可用</div><div class="v">{{ok}}</div></div>
 <div class="card"><div class="k">失败/超时</div><div class="v">{{dead}}</div></div>
 <div class="card"><div class="k">最快</div><div class="v">{{fastest}}</div></div>
 <div class="card"><div class="k">推荐</div><div class="v" style="font-size:13px">{{reco}}</div></div>
</div>
<table>
 <thead><tr><th>#</th><th>服务器</th><th>类型</th><th>解析 IP</th><th>平均延迟</th><th>最小</th>
 <th>最大</th><th>抖动</th><th>丢包</th><th>DNS</th><th>延迟对比</th><th>公网 IP</th><th>错误</th></tr></thead>
 <tbody>{{rows}}</tbody>
</table>
<div class="foot">由 {{app}} v{{ver}} 生成 · 延迟基于 STUN Binding 往返时间 (RTT) · 丢包 = 未收到响应的采样占比</div>
</body></html>"""

    mapping = {
        "when": meta.get("when", ""),
        "host": html.escape(str(meta.get("host", ""))),
        "samples": meta.get("samples", ""),
        "timeout": meta.get("timeout", ""),
        "workers": meta.get("workers", ""),
        "dns": html.escape(str(meta.get("dns", "系统"))),
        "mode": html.escape(str(meta.get("mode", "全部 / 混合"))),
        "pubip": html.escape(pub_text),
        "total": len(results),
        "ok": len(ok_list),
        "dead": len(results) - len(ok_list),
        "fastest": ("%.1f ms" % ok_list[0].avg_ms) if ok_list else "无",
        "rows": "\n".join(rows),
        "app": html.escape(APP_NAME),
        "ver": APP_VERSION,
        "warn": "",
        "reco": "-",
    }
    # 高丢包警告 + 推荐 (优先低延迟且少丢包的)
    lossy = [r for r in ok_list if r.loss_pct >= 50]
    if lossy:
        names = ", ".join("%s:%d (丢包%.0f%%)" % (r.host, r.port, r.loss_pct)
                          for r in sorted(lossy, key=lambda x: x.avg_ms)[:6])
        mapping["warn"] = ("⚠ 有 %d 个服务器丢包率 ≥ 50%%, 延迟数字好看但实际不稳定, 不建议使用: %s"
                           % (len(lossy), html.escape(names)))
    reliable = [r for r in ok_list if r.loss_pct < 20] or ok_list
    if reliable:
        top = sorted(reliable, key=lambda r: r.avg_ms)[:3]
        mapping["reco"] = html.escape(", ".join(r.host for r in top))
    for key, value in mapping.items():
        doc = doc.replace("{{%s}}" % key, str(value))

    with open(path, "w", encoding="utf-8") as fh:
        fh.write(doc)


def stun_url(host: str, port: int, keep_port: bool = True) -> str:
    """生成 stun: URL。标准端口 3478 默认省略, 非标准端口保留 (否则会连不上)。

    IPv6 必须带方括号 (RFC 7064), 否则末尾那段会被当成地址的一部分。
    """
    literal = _is_ipv6_literal(host)
    if keep_port and port != DEFAULT_STUN_PORT:
        if literal:
            return "stun:[%s]:%d" % (host, port)
        return "stun:%s:%d" % (host, port)
    if literal:
        return "stun:[%s]" % host
    return "stun:%s" % host


def build_webrtc_config(results: List[StunResult], count: int = 3,
                        keep_port: bool = True) -> str:
    """把最快的若干个服务器转成 WebRTC iceServers 配置片段。

    keep_port=True 时仅保留非标准端口 (Google 是 19302, nextcloud 是 443, 去掉就连不上了)。
    """
    servers = [{"urls": stun_url(r.host, r.port, keep_port)} for r in results if r.ok][:count]
    return json.dumps({"iceServers": servers}, ensure_ascii=False, indent=2)


# --------------------------------------------------------------------------
# 命令行模式
# --------------------------------------------------------------------------
def cli_run(args) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        pass

    if args.update_list:
        try:
            servers = fetch_online_list()
            path = args.list or os.path.join(app_dir(), "servers.txt")
            total = write_servers_file(
                path, servers,
                "# STUN 服务器清单 (自动更新于 %s)" % time.strftime("%Y-%m-%d %H:%M"))
            print("已更新列表: %d 条 -> %s" % (total, path))
        except Exception as exc:  # noqa: BLE001
            print("更新失败: %s" % exc)
            return 1
        if not args.cli:
            return 0

    all_servers = load_servers(args.list)
    if not all_servers:
        print("没有可用的服务器地址")
        return 1
    servers, skipped = select_servers(all_servers, args.kind, args.family)
    if not servers:
        print("当前筛选条件下没有可测的服务器 (条目=%s, 通道=%s)"
              % (args.kind, args.family))
        return 1
    counts = count_by_kind(servers)

    dns_servers = parse_dns_option(args.dns)
    dns_label = args.dns if args.dns else "系统"

    print("%s v%s" % (APP_NAME, APP_VERSION))
    print("正在测试 %d 个 STUN 服务器 (采样 %d 次, 超时 %.1fs, 并发 %d, DNS: %s) ..."
          % (len(servers), args.samples, args.timeout, args.workers, dns_label))
    print("条目=%s  通道=%s   IPv4 %d · IPv6 %d · 域名 %d%s"
          % (args.kind, args.family, counts["ipv4"], counts["ipv6"], counts["domain"],
             ("   (按通道跳过 %d 条)" % skipped) if skipped else ""))
    start = time.perf_counter()
    done = {"n": 0}
    lock = threading.Lock()

    def on_result(_res):
        with lock:
            done["n"] += 1
            if done["n"] % 25 == 0 or done["n"] == len(servers):
                sys.stdout.write("\r  已完成 %d/%d" % (done["n"], len(servers)))
                sys.stdout.flush()

    results = run_all(servers, timeout=args.timeout, samples=args.samples,
                      interval=args.interval, workers=args.workers,
                      dns_servers=dns_servers, family=args.family, on_result=on_result)
    sys.stdout.write("\r" + " " * 40 + "\r")
    print("测试完成, 用时 %.1f 秒\n" % (time.perf_counter() - start))

    ok = [r for r in results if r.ok]
    print("== 延迟排名 (可用 %d / 共 %d) ==" % (len(ok), len(results)))
    print("%-4s %-42s %-10s %10s %10s %8s %8s %s"
          % ("#", "服务器", "类型", "平均(ms)", "最小(ms)", "抖动", "丢包", "公网IP"))
    print("-" * 118)
    for idx, r in enumerate(ok, 1):
        print("%-4d %-42s %-10s %10.1f %10.1f %8.1f %7.0f%% %s"
              % (idx, format_server_line(r.host, r.port), result_type_label(r),
                 r.avg_ms, r.min_ms, r.jitter_ms, r.loss_pct, r.public_ip or "-"))
    if not ok:
        print("(本次没有任何服务器响应, 可能是本地网络屏蔽了 UDP 或限制了出站端口)")
    lossy = [r for r in ok if r.loss_pct >= 50]
    if lossy:
        print("\n注意: %d 个服务器丢包率 ≥ 50%%, 延迟数字好看但实际不稳定, 不建议使用:"
              % len(lossy))
        for r in sorted(lossy, key=lambda x: x.avg_ms)[:5]:
            print("    %-42s 延迟 %6.1f ms  丢包 %.0f%%"
                  % (format_server_line(r.host, r.port), r.avg_ms, r.loss_pct))

    failed = [r for r in results if not r.ok]
    if failed:
        by_reason = {}
        for r in failed:
            key = "DNS解析失败" if r.status == "DNS失败" else (r.error or "无响应/超时")
            by_reason.setdefault(key, []).append(r)
        print("\n== 失败统计 (%d 个) ==" % len(failed))
        for reason, group in sorted(by_reason.items(), key=lambda kv: -len(kv[1])):
            sample = ", ".join(format_server_line(r.host, r.port) for r in group[:5])
            more = " ..." if len(group) > 5 else ""
            print("  %-20s %3d 个   %s%s" % (reason[:20], len(group), sample, more))

    meta = {"when": time.strftime("%Y-%m-%d %H:%M:%S"), "host": socket.gethostname(),
            "samples": args.samples, "timeout": args.timeout, "workers": args.workers,
            "dns": dns_label, "mode": "条目=%s / 通道=%s" % (args.kind, args.family)}
    if args.export_csv:
        export_csv(args.export_csv, results)
        print("\nCSV 报告: %s" % os.path.abspath(args.export_csv))
    if args.export_html:
        export_html(args.export_html, results, meta)
        print("HTML 报告: %s" % os.path.abspath(args.export_html))
    if args.print_config:
        print("\n== 最快 %d 个的 WebRTC 配置 ==" % args.config_count)
        print(build_webrtc_config(results, args.config_count))
    return 0


# --------------------------------------------------------------------------
# 图形界面
# --------------------------------------------------------------------------

# 从 GitHub 导入时可选择的范围 (标签 -> 要抓的文件下标, None 表示全部)
LIST_SCOPE_LABELS = ["全部 (域名 + IPv4 + IPv6)", "只导入域名", "只导入 IPv4 地址", "只导入 IPv6 地址"]
LIST_SCOPE_FILES = {
    "全部 (域名 + IPv4 + IPv6)": None,   # 三个文件都抓
    "只导入域名": [0],                    # valid_hosts.txt
    "只导入 IPv4 地址": [1],              # valid_ipv4s.txt
    "只导入 IPv6 地址": [2],              # valid_ipv6s.txt
}


class ListManager:
    """「服务器列表管理」窗口。

    三种手动更新方式:
      ① 直接在文本框里改, 点「保存并重载」写回 servers.txt
      ② 「快速添加」: 粘贴一行或多行地址, 自动追加去重后写回
      ③ 「从 GitHub 导入」: 按域名 / IPv4 / IPv6 分类抓取, 可选择追加或替换
    """

    def __init__(self, parent, path, on_changed=None):
        import tkinter as tk
        from tkinter import ttk

        self.path = path
        self.on_changed = on_changed
        self.import_queue = queue.Queue()
        self.busy = False

        win = tk.Toplevel(parent)
        self.win = win
        win.title("服务器列表管理 — %s" % os.path.basename(path))
        win.geometry("860x640")
        win.minsize(720, 520)
        win.transient(parent)

        # ---------- 顶部: 路径与统计 ----------
        top = ttk.Frame(win, padding=(12, 10, 12, 4))
        top.pack(fill="x")
        ttk.Label(top, text="列表文件:").pack(side="left")
        ttk.Label(top, text=path, style="Sum.TLabel").pack(side="left", padx=(6, 0))

        self.stat = tk.Label(win, text="", anchor="w", bg="#f0f2f4", fg="#57606a",
                             font=("Microsoft YaHei UI", 10), justify="left")
        self.stat.pack(fill="x", padx=12, ipady=4)

        # ---------- 中间: 内置编辑器 ----------
        mid = ttk.Frame(win, padding=(12, 6, 12, 0))
        mid.pack(fill="both", expand=True)
        self.text = tk.Text(mid, wrap="none", undo=True, font=("Consolas", 10),
                             borderwidth=1, relief="solid", background="#ffffff")
        ybar = ttk.Scrollbar(mid, orient="vertical", command=self.text.yview)
        xbar = ttk.Scrollbar(mid, orient="horizontal", command=self.text.xview)
        self.text.configure(yscrollcommand=ybar.set, xscrollcommand=xbar.set)
        self.text.grid(row=0, column=0, sticky="nsew")
        ybar.grid(row=0, column=1, sticky="ns")
        xbar.grid(row=1, column=0, sticky="ew")
        mid.rowconfigure(0, weight=1)
        mid.columnconfigure(0, weight=1)

        ttk.Label(win, text="每行一个 host:port；# 开头是注释。"
                            "IPv6 带端口请写成 [地址]:端口（不写方括号会把端口当成地址末段）。",
                  style="Sum.TLabel").pack(fill="x", padx=12, pady=(4, 0))

        # ---------- 快速添加 ----------
        add = ttk.Frame(win, padding=(12, 8, 12, 0))
        add.pack(fill="x")
        ttk.Label(add, text="快速添加:").pack(side="left")
        self.add_var = tk.StringVar()
        self.add_entry = ttk.Entry(add, textvariable=self.add_var)
        self.add_entry.pack(side="left", fill="x", expand=True, padx=(6, 6))
        ttk.Button(add, text="添加", command=self.quick_add).pack(side="left")
        ttk.Label(add, text="（可一次粘贴多行）", style="Sum.TLabel").pack(side="left", padx=6)

        # ---------- 从 GitHub 导入 ----------
        imp = ttk.Frame(win, padding=(12, 6, 12, 0))
        imp.pack(fill="x")
        ttk.Label(imp, text="从 GitHub 导入:").pack(side="left")
        # 用 StringVar 存标签: IntVar 绑到 readonly Combobox 上会显示成 "0"
        self.scope = tk.StringVar(value=LIST_SCOPE_LABELS[0])
        ttk.Combobox(imp, textvariable=self.scope, width=24, state="readonly",
                     values=LIST_SCOPE_LABELS).pack(side="left", padx=(6, 6))
        self.replace_mode = tk.BooleanVar(value=False)
        ttk.Checkbutton(imp, text="替换现有内容", variable=self.replace_mode).pack(side="left")
        ttk.Button(imp, text="导入", command=self.import_from_github).pack(side="left", padx=6)

        # ---------- 底部按钮 ----------
        bottom = ttk.Frame(win, padding=(12, 8, 12, 10))
        bottom.pack(fill="x")
        ttk.Button(bottom, text="✔ 保存并重载", command=self.save).pack(side="left")
        ttk.Button(bottom, text="放弃修改", command=self.reload).pack(side="left", padx=6)
        ttk.Button(bottom, text="整理（去掉无效行）", command=self.clean_file).pack(side="left")
        ttk.Separator(bottom, orient="vertical").pack(side="left", fill="y", padx=10)
        ttk.Button(bottom, text="用记事本打开", command=self.open_externally).pack(side="left")
        ttk.Button(bottom, text="关闭", command=win.destroy).pack(side="right")

        self.msg = tk.Label(win, text="", anchor="w", bg="#f0f2f4", fg="#57606a",
                            font=("Microsoft YaHei UI", 10))
        self.msg.pack(fill="x", padx=12, pady=(0, 8), ipady=3)

        self.reload()

    # ------------------------------------------------------------------
    # 读写与统计
    # ------------------------------------------------------------------
    def reload(self):
        """从磁盘重新载入编辑器内容 (放弃未保存的修改)。"""
        if not os.path.isfile(self.path):
            write_servers_file(self.path, [],
                               "# STUN 服务器清单 (每行一个 host:port, 可自由增删)")
        with open(self.path, "r", encoding="utf-8-sig", errors="ignore") as fh:
            content = fh.read()
        self.text.delete("1.0", "end")
        self.text.insert("1.0", content)
        self.update_stats()
        self.say("已从磁盘载入 %s" % os.path.basename(self.path))

    def save(self, quiet=False):
        """把编辑器内容写回文件。返回 (写入行数, 无效行数, 疑似歧义行数)。"""
        from tkinter import messagebox
        content = self.text.get("1.0", "end-1c")
        lines = content.splitlines()
        entries, bad = scan_server_text(content)
        ambiguous = [ln.strip() for ln in lines
                     if ln.strip().count(":") >= 2 and _is_ipv6_literal(ln.strip())]
        with open(self.path, "w", encoding="utf-8") as fh:
            fh.write(content if content.endswith("\n") else content + "\n")
        self.update_stats()
        if self.on_changed:
            try:
                self.on_changed()
            except Exception:  # noqa: BLE001
                pass
        if bad and not quiet:
            messagebox.showwarning(
                "已保存，但有 %d 条无法识别" % len(bad),
                "已写入 %d 行，其中 %d 条认不出来，不会参与测试：\n\n%s\n\n"
                "点「整理（去掉无效行）」可以自动清理。"
                % (len(lines), len(bad), "\n".join(bad[:8])
                   + ("\n..." if len(bad) > 8 else "")))
        elif ambiguous and not quiet:
            messagebox.showwarning(
                "已保存，但有歧义的写法",
                "这几行看起来是想写「IPv6:端口」，但 IPv6 地址本身就有多段，端口会被当成地址末段：\n\n%s\n\n"
                "请改成方括号写法，例如 [2606:4700:49::]:3478"
                % "\n".join(ambiguous[:8]) + ("\n..." if len(ambiguous) > 8 else ""))
        return len(lines), len(bad), len(ambiguous)

    def quick_add(self):
        """把输入框里的内容追加到列表 (支持一次粘贴多行/空格分隔的一堆地址)。"""
        from tkinter import messagebox
        raw = self.add_var.get().strip()
        if not raw:
            return
        # 换行、空格、制表符、逗号、分号都算分隔符
        pieces = split_server_tokens(raw)
        good, bad = [], []
        for chunk in pieces:
            if parse_server_line(chunk) is None:
                bad.append(chunk)
            else:
                good.append(chunk)
        if not good:
            messagebox.showerror("添加失败", "这些内容都不是有效的服务器地址：\n\n%s"
                                 % "\n".join(bad[:8]))
            return
        # 去掉与现有内容重复的
        existing = set()
        for line in self.text.get("1.0", "end-1c").splitlines():
            item = parse_server_line(line.strip())
            if item:
                existing.add(item)
        added = []
        for chunk in good:
            item = parse_server_line(chunk)
            if item in existing:
                continue
            existing.add(item)
            added.append(format_server_line(item[0], item[1]))
        if not added:
            messagebox.showinfo("没有新增", "这些地址清单里已经有了。")
            return
        self.text.insert("end", ("\n" if self.text.get("1.0", "end-1c").strip() else "") +
                         "\n".join(added) + "\n")
        self.add_var.set("")
        self.save(quiet=True)
        self.say("已添加 %d 条并保存（跳过重复 %d 条%s）"
                 % (len(added), len(good) - len(added),
                    "，%d 条格式无效" % len(bad) if bad else ""))
        if bad:
            messagebox.showwarning("部分无效", "已添加 %d 条，下面这些无法识别被跳过：\n\n%s"
                                   % (len(added), "\n".join(bad[:8])))

    def update_stats(self):
        """刷新顶部统计。"""
        content = self.text.get("1.0", "end-1c")
        entries, bad = scan_server_text(content)
        counts = count_by_kind(entries)
        merged = count_by_kind(load_servers(self.path))
        warn = ""
        if bad:
            warn = ("   ⚠ %d 条无法识别, 不会参与测试:\n     %s"
                    % (len(bad), "   ".join(bad[:6]) + ("  ..." if len(bad) > 6 else "")))
        self.stat.configure(
            text="文件里: %d 条有效  (IPv4 %d · IPv6 %d · 域名 %d)%s\n"
                 "实际会测: %d 条  (IPv4 %d · IPv6 %d · 域名 %d)  ← 内置字面地址会自动合并进来"
                 % (len(entries), counts["ipv4"], counts["ipv6"], counts["domain"], warn,
                    sum(merged.values()), merged["ipv4"], merged["ipv6"], merged["domain"]))

    def clean_file(self):
        """整理文件: 只保留注释和有效条目, 去掉认不出来的片段。"""
        from tkinter import messagebox
        content = self.text.get("1.0", "end-1c")
        kept_lines, dropped = [], []
        for raw_line in content.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                kept_lines.append(raw_line)
                continue
            item = parse_server_line(line)
            if item:
                kept_lines.append(line)
                continue
            tokens = split_server_tokens(_clean_server_line(line))
            good = [t for t in tokens if parse_server_line(t)]
            if good:
                kept_lines.extend(good)
                dropped.extend([t for t in tokens if not parse_server_line(t)])
            else:
                dropped.append(line)
        if not dropped:
            messagebox.showinfo("无需整理", "没有无法识别的条目。")
            return
        if not messagebox.askyesno(
                "确认整理",
                "将去掉 %d 条无法识别的内容（其余原样保留）：\n\n%s\n\n继续？"
                % (len(dropped), "\n".join(dropped[:10])
                   + ("\n..." if len(dropped) > 10 else ""))):
            return
        self.text.delete("1.0", "end")
        self.text.insert("1.0", "\n".join(kept_lines) + "\n")
        self.save(quiet=True)
        self.say("已整理: 去掉 %d 条无法识别的内容" % len(dropped))

    def open_externally(self):
        """用系统默认程序打开列表文件 (记事本 / VS Code 等)。"""
        try:
            if not os.path.isfile(self.path):
                self.save(quiet=True)
            os.startfile(self.path)  # noqa: S606
        except Exception as exc:  # noqa: BLE001
            from tkinter import messagebox
            messagebox.showerror("打开失败", str(exc))

    # ------------------------------------------------------------------
    # 从 GitHub 导入
    # ------------------------------------------------------------------
    def import_from_github(self):
        """按选中的范围抓取清单并写回 (网络请求放到工作线程)。"""
        if self.busy:
            return
        label = self.scope.get()
        idx = LIST_SCOPE_FILES.get(label, None)
        urls = ONLINE_LIST_URLS if idx is None else [ONLINE_LIST_URLS[i] for i in idx]
        replace = self.replace_mode.get()

        def worker():
            lines = []
            err = ""
            for url in urls:
                try:
                    raw = _http_get_text(url)
                except Exception as exc:  # noqa: BLE001
                    err = str(exc)
                    continue
                for line in raw.splitlines():
                    line = line.strip()
                    if line and not line.startswith("#"):
                        lines.append(line)
            self.import_queue.put(("ok", lines, err))

        self.busy = True
        self.say("正在从 GitHub 下载 %s ..." % label)
        threading.Thread(target=worker, daemon=True).start()
        self.win.after(120, self._poll_import)

    def _poll_import(self):
        try:
            kind, lines, err = self.import_queue.get_nowait()
        except queue.Empty:
            self.win.after(120, self._poll_import)
            return
        self.busy = False
        if kind != "ok":
            self.say("导入失败: %s" % err)
            return
        if not lines:
            self.say("导入失败: 没拿到内容 (%s)" % err)
            return
        # 解析 + 去重
        items, seen = [], set()
        for line in lines:
            item = parse_server_line(line)
            if item and item not in seen:
                seen.add(item)
                items.append(item)
        if self.replace_mode.get():
            new_content = "\n".join(format_server_line(h, p) for h, p in items) + "\n"
            self.text.delete("1.0", "end")
            self.text.insert("1.0", new_content)
        else:
            existing = set()
            for line in self.text.get("1.0", "end-1c").splitlines():
                item = parse_server_line(line.strip())
                if item:
                    existing.add(item)
            fresh = [format_server_line(h, p) for h, p in items if (h, p) not in existing]
            if fresh:
                self.text.insert("end", "\n".join(fresh) + "\n")
        self.save(quiet=True)
        counts = count_by_kind(items)
        self.say("✔ 导入完成: %d 条 (IPv4 %d · IPv6 %d · 域名 %d) 已写入 %s"
                 % (len(items), counts["ipv4"], counts["ipv6"], counts["domain"],
                    os.path.basename(self.path)))

    def say(self, text):
        self.msg.configure(text=text, bg="#f0f2f4", fg="#57606a")


def run_gui(args) -> int:
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox

    root = tk.Tk()
    root.title("%s v%s" % (APP_NAME, APP_VERSION))
    root.geometry("1240x720")
    root.minsize(1000, 540)

    style = ttk.Style(root)
    try:
        style.theme_use("vista")
    except tk.TclError:
        pass
    style.configure("Title.TLabel", font=("Microsoft YaHei UI", 14, "bold"))
    style.configure("Sum.TLabel", font=("Microsoft YaHei UI", 10, "bold"))
    # 概览卡片样式
    style.configure("Cap.TLabel", font=("Microsoft YaHei UI", 9), foreground="#6e7781")
    style.configure("Val.TLabel", font=("Microsoft YaHei UI", 16, "bold"))
    style.configure("ValGreen.TLabel", font=("Microsoft YaHei UI", 16, "bold"),
                    foreground="#1a7f37")
    style.configure("ValBlue.TLabel", font=("Microsoft YaHei UI", 16, "bold"),
                    foreground="#0969da")
    style.configure("ValAmber.TLabel", font=("Microsoft YaHei UI", 16, "bold"),
                    foreground="#9a6700")
    style.configure("ValRed.TLabel", font=("Microsoft YaHei UI", 16, "bold"),
                    foreground="#cf222e")
    style.configure("Reco.TLabel", font=("Microsoft YaHei UI", 10, "bold"),
                    foreground="#1a7f37")
    style.configure("Tip.TLabel", font=("Microsoft YaHei UI", 9), foreground="#6e7781")

    state = {
        "results": [],
        "stop": threading.Event(),
        "running": False,
        "sort_col": "avg",
        "sort_desc": False,
        "last_paint": 0.0,
        "worker_done": False,
        "worker_error": "",
        "skipped": 0,
        "kind_counts": {},
        "filter_label": "",
    }
    # 待取消的 after 定时器 (关窗口前统一取消, 否则 Tcl 会报 invalid command name)
    pending_after = {"ids": set()}

    # ---------------- 顶部: 参数 ----------------
    top = ttk.Frame(root, padding=(12, 10, 12, 4))
    top.pack(fill="x")

    ttk.Label(top, text="STUN 服务器延迟测试", style="Title.TLabel").pack(side="left")

    params = ttk.Frame(top)
    params.pack(side="left", padx=24)

    var_workers = tk.IntVar(value=args.workers)
    var_samples = tk.IntVar(value=args.samples)
    var_timeout = tk.DoubleVar(value=args.timeout)
    var_interval = tk.DoubleVar(value=args.interval)

    def labeled(parent, text, var, width=6):
        ttk.Label(parent, text=text).pack(side="left", padx=(8, 3))
        ttk.Spinbox(parent, from_=1, to=512, width=width, textvariable=var).pack(side="left")

    labeled(params, "并发", var_workers)
    labeled(params, "采样次数", var_samples)
    labeled(params, "超时(s)", var_timeout)
    labeled(params, "间隔(s)", var_interval)

    ttk.Label(params, text="DNS").pack(side="left", padx=(8, 3))
    var_dns = tk.StringVar(value="系统")
    dns_box = ttk.Combobox(params, textvariable=var_dns, width=22, state="readonly",
                           values=["系统", "223.5.5.5,119.29.29.29", "223.5.5.5",
                                   "119.29.29.29", "8.8.8.8,1.1.1.1"])
    dns_box.pack(side="left")

    # 条目类型: 挑要测哪些条目 (字面 IPv4 / 字面 IPv6 / 域名)
    ttk.Label(params, text="条目").pack(side="left", padx=(10, 3))
    var_kind = tk.StringVar(value="全部")
    ttk.Combobox(params, textvariable=var_kind, width=9, state="readonly",
                 values=["全部", "IPv4 地址", "IPv6 地址", "域名"]).pack(side="left")

    # 连接通道: 用哪种协议去连 (混合 = IPv4 优先, 域名没 A 记录才走 AAAA)
    ttk.Label(params, text="通道").pack(side="left", padx=(10, 3))
    var_family = tk.StringVar(value="混合")
    ttk.Combobox(params, textvariable=var_family, width=8, state="readonly",
                 values=["混合", "仅 IPv4", "仅 IPv6"]).pack(side="left")

    KIND_MAP = {"全部": "all", "IPv4 地址": "ipv4", "IPv6 地址": "ipv6", "域名": "domain"}
    FAMILY_MAP = {"混合": "all", "仅 IPv4": "ipv4", "仅 IPv6": "ipv6"}

    # ---------------- 工具栏 ----------------
    bar = ttk.Frame(root, padding=(12, 0, 12, 4))
    bar.pack(fill="x")

    btn_start = ttk.Button(bar, text="▶ 开始测试")
    btn_start.pack(side="left")
    btn_stop = ttk.Button(bar, text="■ 停止", state="disabled")
    btn_stop.pack(side="left", padx=6)
    btn_update = ttk.Button(bar, text="更新服务器列表")
    btn_update.pack(side="left", padx=6)
    btn_manage = ttk.Button(bar, text="列表管理")
    btn_manage.pack(side="left")

    ttk.Separator(bar, orient="vertical").pack(side="left", fill="y", padx=10)
    btn_copy = ttk.Button(bar, text="复制地址")
    btn_copy.pack(side="left")
    btn_copy_url = ttk.Button(bar, text="复制 stun: 链接")
    btn_copy_url.pack(side="left", padx=6)
    btn_cfg = ttk.Button(bar, text="复制 WebRTC 配置")
    btn_cfg.pack(side="left")
    ttk.Separator(bar, orient="vertical").pack(side="left", fill="y", padx=10)
    btn_csv = ttk.Button(bar, text="导出 CSV")
    btn_csv.pack(side="left")
    btn_html = ttk.Button(bar, text="导出 HTML 报告")
    btn_html.pack(side="left")

    # ---------------- 结果概览卡片 ----------------
    cards = ttk.Frame(root, padding=(12, 2, 12, 6))
    cards.pack(fill="x")

    card_defs = [
        ("cap_total", "测试总数", "Val.TLabel"),
        ("cap_ok", "可用", "ValGreen.TLabel"),
        ("cap_fail", "失败/超时", "ValRed.TLabel"),
        ("cap_best", "最快", "ValGreen.TLabel"),
        ("cap_avg", "可用均值", "ValBlue.TLabel"),
        ("cap_p90", "P90 延迟", "ValAmber.TLabel"),
    ]
    card_vars = {}
    for key, cap, vstyle in card_defs:
        box = tk.Frame(cards)
        box.pack(side="left", padx=(0, 10))
        ttk.Label(box, text=cap, style="Cap.TLabel").pack(anchor="w")
        var = tk.StringVar(value="-")
        ttk.Label(box, textvariable=var, style=vstyle).pack(anchor="w")
        card_vars[key] = var

    # ---------------- 过滤条 ----------------
    filt = ttk.Frame(root, padding=(12, 0, 12, 4))
    filt.pack(fill="x")
    ttk.Label(filt, text="过滤:").pack(side="left")
    var_filter = tk.StringVar()
    ent_filter = ttk.Entry(filt, textvariable=var_filter, width=28)
    ent_filter.pack(side="left", padx=(4, 10))
    var_only = tk.StringVar(value="全部")
    ttk.Combobox(filt, textvariable=var_only, values=["全部", "仅可用", "仅失败"],
                  state="readonly", width=10).pack(side="left")

    summary = ttk.Label(filt, text="", style="Sum.TLabel")
    summary.pack(side="right")

    # 推荐条: 测试结束后直接给出可用配置
    reco = tk.Label(root, text="", anchor="w", bg="#f0f2f4", fg="#1a7f37",
                    font=("Microsoft YaHei UI", 10, "bold"))
    reco.pack(fill="x", padx=12, pady=(0, 4), ipady=3)

    # 图例: 说明颜色与符号含义
    legend = tk.Frame(root, padx=12)
    legend.pack(fill="x", pady=(0, 2))
    for text, color in (("▓ <100ms 很快", "#1a7f37"), ("▒ <300ms 较快", "#0969da"),
                        ("░ <600ms 一般", "#9a6700"), ("· >600ms 较慢", "#cf222e")):
        lbl = tk.Label(legend, text=text, fg=color, font=("Microsoft YaHei UI", 9))
        lbl.pack(side="left", padx=(0, 14))
    tk.Label(legend, text="● 正常   ✕ 失败/超时   █ 前三名",
             fg="#6e7781", font=("Microsoft YaHei UI", 9)).pack(side="right")

    # ---------------- 表格 ----------------
    table_frame = ttk.Frame(root, padding=(12, 0, 12, 0))
    table_frame.pack(fill="both", expand=True)

    columns = ("rank", "server", "type", "ip", "status", "avg", "min", "max", "jitter", "loss", "dns", "bar", "pubip")
    headers = {
        "rank": "#", "server": "服务器", "type": "类型", "ip": "解析 IP", "status": "状态",
        "avg": "平均延迟(ms)", "min": "最小(ms)", "max": "最大(ms)",
        "jitter": "抖动(ms)", "loss": "丢包", "dns": "DNS(ms)",
        "bar": "延迟对比", "pubip": "公网 IP",
    }
    widths = {"rank": 42, "server": 180, "type": 88, "ip": 118, "status": 68, "avg": 88,
              "min": 72, "max": 72, "jitter": 72, "loss": 62, "dns": 66,
              "bar": 104, "pubip": 118}

    tree = ttk.Treeview(table_frame, columns=columns, show="headings",
                        selectmode="extended")
    for col in columns:
        tree.heading(col, text=headers[col],
                     command=lambda c=col: sort_by(c))
        tree.column(col, width=widths[col], anchor="w",
                    stretch=(col in ("server", "ip", "pubip", "bar")))
    vsb = ttk.Scrollbar(table_frame, orient="vertical", command=tree.yview)
    hsb = ttk.Scrollbar(table_frame, orient="horizontal", command=tree.xview)
    tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
    tree.grid(row=0, column=0, sticky="nsew")
    vsb.grid(row=0, column=1, sticky="ns")
    hsb.grid(row=1, column=0, sticky="ew")
    table_frame.rowconfigure(0, weight=1)
    table_frame.columnconfigure(0, weight=1)

    # 延迟分档配色: 越快越绿, 越慢越红; 失败行灰显
    tree.tag_configure("ok", foreground="#1f2328")
    tree.tag_configure("dead", foreground="#a0a6ad")
    tree.tag_configure("fast", foreground="#1a7f37")
    tree.tag_configure("good", foreground="#0969da")
    tree.tag_configure("mid", foreground="#9a6700")
    tree.tag_configure("slow", foreground="#cf222e")
    tree.tag_configure("rank1", background="#d7f5dd", foreground="#0f5323")
    tree.tag_configure("rank2", background="#e2eefb", foreground="#0b4a91")
    tree.tag_configure("rank3", background="#fdf2d0", foreground="#7a5200")
    tree.tag_configure("lossy", foreground="#cf222e")

    # ---------------- 进度条 ----------------
    bottom = ttk.Frame(root, padding=(12, 8, 12, 10))
    bottom.pack(fill="x")
    progress = ttk.Progressbar(bottom, mode="determinate", maximum=100)
    progress.pack(fill="x")
    status = tk.Label(bottom, text="就绪", anchor="w", bg="#f0f2f4", fg="#57606a",
                       font=("Microsoft YaHei UI", 10))
    status.pack(side="left", fill="x", pady=(5, 0), ipady=3)
    var_pub = tk.Label(bottom, text="", anchor="e", bg="#f0f2f4", fg="#57606a",
                        font=("Microsoft YaHei UI", 10))
    var_pub.pack(side="right", fill="x", pady=(5, 0), ipady=3)

    # ---------------- 内部逻辑 ----------------
    def visible_results():
        text = var_filter.get().strip().lower()
        mode = var_only.get()
        rows = state["results"]
        if mode == "仅可用":
            rows = [r for r in rows if r.ok]
        elif mode == "仅失败":
            rows = [r for r in rows if not r.ok]
        if text:
            rows = [r for r in rows
                    if text in r.host.lower() or text in r.resolved_ip.lower()
                    or text in (r.public_ip or "").lower()]
        key = state["sort_col"]
        if key == "avg":
            rows = sorted(rows, key=lambda r: (not r.ok, r.avg_ms))
        elif key == "rank":
            rows = sorted(rows, key=lambda r: (not r.ok, r.avg_ms))
        elif key == "status":
            rows = sorted(rows, key=lambda r: (r.ok, r.status))
        else:
            rows = sorted(rows, key=lambda r: (not r.ok, getattr(r, key, 0) if r.ok else 0))
        if state["sort_desc"]:
            rows.reverse()
        return rows

    def latency_tier(ms: float) -> str:
        """按延迟分档, 返回着色 tag。"""
        if ms < 100:
            return "fast"
        if ms < 300:
            return "good"
        if ms < 600:
            return "mid"
        return "slow"

    def type_label(r) -> str:
        """这一行用的是什么类型 / 走的什么通道。"""
        return result_type_label(r)

    def refresh_table():
        # 重建前记下当前选中的服务器, 重建后恢复 (测试中刷新不该丢选中项)
        keep = set()
        for item in tree.selection():
            vals = tree.item(item, "values")
            if vals and len(vals) > 1:
                keep.add(vals[1])
        tree.delete(*tree.get_children())
        rows = visible_results()
        ok_rows = [r for r in rows if r.ok]
        # 延迟条用对数刻度: 线性映射下 200ms 和 900ms 几乎一样长, 区分不出
        best = min((r.avg_ms for r in ok_rows), default=0.0)
        worst = max((r.avg_ms for r in ok_rows), default=0.0)
        bar_max = 12
        import math
        lo = math.log10(max(10.0, best))
        hi = math.log10(max(lo + 0.3, worst))
        log_span = max(0.3, hi - lo)
        # 三种填充字符对应三档质量, 即使不着色也能一眼看出快慢
        tier_char = {"fast": "▓", "good": "▒", "mid": "░", "slow": "·"}

        for idx, r in enumerate(rows, 1):
            if r.ok:
                loss = r.loss_pct
                if idx <= 3 and loss < 20:
                    tag = "rank%d" % idx
                    fill_char = "█"
                elif loss >= 50:
                    # 丢包过半: 延迟再低也不可靠, 单独标红
                    tag = "lossy"
                    fill_char = tier_char[latency_tier(r.avg_ms)]
                else:
                    tier = latency_tier(r.avg_ms)
                    tag = tier
                    fill_char = tier_char[tier]
                # 延迟条: 越快条越长 (对数刻度)
                ratio = (math.log10(max(10.0, r.avg_ms)) - lo) / log_span
                filled = bar_max - int(ratio * bar_max)
                filled = max(1, min(bar_max, filled))
                bar = fill_char * filled
                loss_text = "%.0f%%" % loss
                if loss > 0:
                    status_text = "● 正常" if loss < 20 else "⚠ 丢包"
                else:
                    status_text = "● 正常"
                values = (str(idx), format_server_line(r.host, r.port), type_label(r),
                          r.resolved_ip,
                          status_text, "%.1f" % r.avg_ms, "%.1f" % r.min_ms,
                          "%.1f" % r.max_ms, "%.1f" % r.jitter_ms, loss_text,
                          "%.0f" % r.dns_ms, bar, r.public_ip or "-")
            else:
                tag = "dead"
                mark = {"DNS失败": "✕ DNS失败", "超时": "✕ 超时",
                        "失败": "✕ 失败", "已取消": "— 已取消",
                        "跳过": "— 已跳过"}.get(r.status, "✕ %s" % r.status)
                values = ("", format_server_line(r.host, r.port), type_label(r),
                          r.resolved_ip or "-",
                          mark, "-", "-", "-", "-", "-", "%.0f" % r.dns_ms, "", "-")
            item = tree.insert("", "end", values=values, tags=(tag,))
            if keep and values[1] in keep:
                tree.selection_add(item)

        ok = [r for r in state["results"] if r.ok]
        total = len(state["results"])
        counts = state.get("kind_counts") or {}
        mix = ""
        if counts:
            mix = "   本轮条目: IPv4 %d · IPv6 %d · 域名 %d" % (
                counts.get("ipv4", 0), counts.get("ipv6", 0), counts.get("domain", 0))
        skip = state.get("skipped") or 0
        if skip:
            mix += "   (跳过 %d)" % skip
        invalid = state.get("invalid") or []
        if invalid:
            mix += "   ⚠ %d 条无法识别未测试" % len(invalid)
        if ok:
            summary.configure(text="可用 %d / %d   最快 %s:%d  %.1f ms%s"
                              % (len(ok), total, ok[0].host, ok[0].port, ok[0].avg_ms, mix))
        else:
            summary.configure(text="可用 0 / %d%s" % (total, mix))

    def sort_by(col):
        if state["sort_col"] == col:
            state["sort_desc"] = not state["sort_desc"]
        else:
            state["sort_col"] = col
            state["sort_desc"] = False
        refresh_table()

    var_filter.trace_add("write", lambda *a: refresh_table())
    var_only.trace_add("write", lambda *a: refresh_table())

    def on_result(res):
        """工作线程只往队列里塞数据, 不碰任何 Tk 对象 (Tk 不是线程安全的)。"""
        result_queue.put(res)

    done_count = {"n": 0}
    current_servers = []
    result_queue = queue.Queue()
    update_queue = queue.Queue()

    def _drain_queue():
        """主线程轮询队列, 增量刷新界面。"""
        got = 0
        finished = False
        while True:
            try:
                res = result_queue.get_nowait()
            except queue.Empty:
                break
            if res is None:
                finished = True
                continue
            state["results"].append(res)
            got += 1
        if got:
            done_count["n"] = len(state["results"])
            n = done_count["n"]
            total = len(current_servers) or 1
            progress["value"] = 100.0 * n / total
            status.configure(text="测试中... %d/%d" % (n, total))
            now = time.time()
            if n == total or (now - state.get("last_paint", 0)) > 0.4:
                state["last_paint"] = now
                state["results"].sort(key=lambda r: (not r.ok, r.avg_ms))
                refresh_table()
        if finished:
            finish_test()
            return
        if state["running"]:
            root.after(80, _drain_queue)

    def start_test():
        if state["running"]:
            return
        all_servers, invalid = load_servers_report(args.list)
        if not all_servers:
            messagebox.showwarning("提示", "没有可用的服务器地址")
            return
        kind = KIND_MAP.get(var_kind.get(), "all")
        family = FAMILY_MAP.get(var_family.get(), "all")
        servers, skipped = select_servers(all_servers, kind, family)
        if not servers:
            messagebox.showwarning(
                "提示",
                "当前筛选条件下没有可测的服务器\n"
                "条目=%s · 通道=%s\n\n"
                "提示: 通道选「仅 IPv4」时会自动跳过 IPv6 地址条目, 反之亦然。"
                % (var_kind.get(), var_family.get()))
            return
        state["running"] = True
        state["results"] = []
        state["stop"].clear()
        state["worker_done"] = False
        state["worker_error"] = ""
        state["skipped"] = skipped
        state["invalid"] = invalid
        state["kind_counts"] = count_by_kind(servers)
        state["filter_label"] = "%s · %s" % (var_kind.get(), var_family.get())
        done_count["n"] = 0
        current_servers.clear()
        current_servers.extend(servers)
        tree.delete(*tree.get_children())
        progress["value"] = 0
        btn_start.configure(state="disabled")
        btn_stop.configure(state="normal")
        hint = "   ⚠ %d 条无法识别, 不会参与测试" % len(invalid) if invalid else ""
        status.configure(text="测试中... 0/%d%s" % (len(servers), hint))

        def worker():
            try:
                run_all(servers, timeout=var_timeout.get(), samples=var_samples.get(),
                        interval=var_interval.get(), workers=var_workers.get(),
                        stop_event=state["stop"],
                        dns_servers=parse_dns_option(var_dns.get()),
                        family=family,
                        on_result=on_result)
            except Exception as exc:  # noqa: BLE001
                state["worker_error"] = str(exc)
            finally:
                state["worker_done"] = True
                # 只投递一个空事件, 由主线程的轮询循环去收尾
                result_queue.put(None)

        threading.Thread(target=worker, daemon=True).start()
        root.after(80, _drain_queue)

    def update_cards():
        """刷新顶部概览卡片 + 推荐条。"""
        results = state["results"]
        total = len(results)
        ok = [r for r in results if r.ok]
        avail = len(ok)
        card_vars["cap_total"].set(str(total))
        card_vars["cap_ok"].set(str(avail))
        card_vars["cap_fail"].set(str(total - avail))
        if ok:
            card_vars["cap_best"].set("%.1f ms" % min(r.avg_ms for r in ok))
            card_vars["cap_avg"].set("%.1f ms" % (sum(r.avg_ms for r in ok) / len(ok)))
            latencies = sorted(r.avg_ms for r in ok)
            p90 = latencies[min(len(latencies) - 1, int(len(latencies) * 0.9))]
            card_vars["cap_p90"].set("%.1f ms" % p90)
            # 推荐优先挑「延迟低 + 丢包少」的, 单看延迟会选到不可靠的
            reliable = [r for r in ok if r.loss_pct < 20] or ok
            top = sorted(reliable, key=lambda r: r.avg_ms)[:3]
            reco.configure(text="★ 推荐使用:  " + "   |   ".join(
                "%s  %.1f ms" % (r.host, r.avg_ms) for r in top)
                + "     (选中表格任意行, 双击或 Ctrl+C 复制地址)")
        else:
            card_vars["cap_best"].set("-")
            card_vars["cap_avg"].set("-")
            card_vars["cap_p90"].set("-")
            reco.configure(text="")

    def finish_test():
        state["running"] = False
        btn_start.configure(state="normal")
        btn_stop.configure(state="disabled")
        progress["value"] = 100
        state["results"].sort(key=lambda r: (not r.ok, r.avg_ms))
        refresh_table()
        update_cards()
        ips = sorted({r.public_ip for r in state["results"] if r.public_ip})
        var_pub.configure(text="公网出口: " + (", ".join(ips) if ips else "未知"))
        ok = [r for r in state["results"] if r.ok]
        label = state.get("filter_label") or ""
        tail = ("   · 条目=%s" % label) if label else ""
        if state["stop"].is_set():
            status.configure(text="⚠ 已取消 — 完成 %d / %d, 下方为已测得的结果%s"
                             % (done_count["n"], len(current_servers), tail),
                             bg="#fff4e5", fg="#9a6700")
        elif state.get("worker_error"):
            status.configure(text="✕ 出错: %s" % state["worker_error"],
                             bg="#ffebe9", fg="#cf222e")
        else:
            status.configure(text="✔ 测试完成 — 可用 %d / %d  (最快 %.1f ms)%s"
                             % (len(ok), len(state["results"]),
                                min((r.avg_ms for r in ok), default=0.0), tail),
                             bg="#d7f5dd", fg="#0f5323")
        if args.gui_auto_export:
            meta = {"when": time.strftime("%Y-%m-%d %H:%M:%S"), "host": socket.gethostname(),
                    "samples": var_samples.get(), "timeout": var_timeout.get(),
                    "workers": var_workers.get(), "dns": var_dns.get(),
                    "mode": state.get("filter_label", "")}
            try:
                export_html(args.gui_auto_export, state["results"], meta)
                status.configure(text="✔ 测试完成 · 报告已保存: %s" % os.path.abspath(args.gui_auto_export),
                                 bg="#d7f5dd", fg="#0f5323")
            except Exception as exc:  # noqa: BLE001
                status.configure(text="完成 (报告导出失败: %s)" % exc, bg="#ffebe9", fg="#cf222e")
        if args.gui_auto_exit:
            root.after(1500, root.destroy)

    def stop_test():
        if not state["running"]:
            return
        state["stop"].set()
        btn_stop.configure(state="disabled")
        status.configure(text="正在取消... (已完成 %d/%d)" % (done_count["n"], len(current_servers)))
        summary.configure(text="正在取消, 已完成 %d / %d"
                          % (done_count["n"], len(current_servers)))
    def update_list():
        # 工作线程不能直接调 root.after (Tk 非线程安全), 走队列由主线程处理
        def worker():
            try:
                servers = fetch_online_list()
                path = args.list or os.path.join(app_dir(), "servers.txt")
                total = write_servers_file(
                    path, servers,
                    "# STUN 服务器清单 (自动更新于 %s)" % time.strftime("%Y-%m-%d %H:%M"))
                update_queue.put(("ok", total, path))
            except Exception as exc:  # noqa: BLE001
                update_queue.put(("err", str(exc), ""))

        def poll_update():
            try:
                kind, data, extra = update_queue.get_nowait()
            except queue.Empty:
                root.after(120, poll_update)
                return
            if kind == "ok":
                messagebox.showinfo("更新完成", "已下载 %d 个服务器\n保存到: %s" % (data, extra))
                status.configure(text="列表已更新: %d 条" % data)
            else:
                messagebox.showerror("更新失败", str(data))
                status.configure(text="更新失败", bg="#ffebe9", fg="#cf222e")

        status.configure(text="正在下载服务器列表...")
        threading.Thread(target=worker, daemon=True).start()
        root.after(120, poll_update)

    def list_path() -> str:
        return args.list or os.path.join(app_dir(), "servers.txt")

    def open_list():
        """打开「列表管理」窗口: 手动编辑 / 快速添加 / 按类型从 GitHub 导入。"""
        path = list_path()
        if not os.path.isfile(path):
            load_servers(path)
        manager = ListManager(root, path, on_changed=on_list_changed)
        return manager

    def on_list_changed():
        """列表被手动改动后, 刷新主界面的状态提示。"""
        servers = load_servers(list_path())
        counts = count_by_kind(servers)
        status.configure(text="列表已更新: %d 条 (IPv4 %d · IPv6 %d · 域名 %d)"
                         % (len(servers), counts["ipv4"], counts["ipv6"], counts["domain"]))

    def do_export_csv():
        if not state["results"]:
            messagebox.showinfo("提示", "还没有测试结果")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".csv", filetypes=[("CSV 文件", "*.csv")],
            initialfile="stun_latency_%s.csv" % time.strftime("%Y%m%d_%H%M%S"))
        if not path:
            return
        export_csv(path, state["results"])
        messagebox.showinfo("导出完成", "已保存:\n%s" % os.path.abspath(path))

    def do_export_html():
        if not state["results"]:
            messagebox.showinfo("提示", "还没有测试结果")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".html", filetypes=[("HTML 文件", "*.html")],
            initialfile="stun_latency_%s.html" % time.strftime("%Y%m%d_%H%M%S"))
        if not path:
            return
        meta = {"when": time.strftime("%Y-%m-%d %H:%M:%S"), "host": socket.gethostname(),
                "samples": var_samples.get(), "timeout": var_timeout.get(),
                "workers": var_workers.get(), "dns": var_dns.get(),
                "mode": state.get("filter_label", "")}
        export_html(path, state["results"], meta)
        messagebox.showinfo("导出完成", "已保存:\n%s" % os.path.abspath(path))

    def selected_servers():
        """返回当前选中的行对应的服务器对象 (按表格显示顺序)。"""
        sel = tree.selection()
        if not sel:
            return []
        by_host = {(r.host, r.port): r for r in state["results"]}
        picked = []
        for item in sel:
            values = tree.item(item, "values")
            if not values:
                continue
            server_text = values[1]  # "host:port", IPv6 写作 "[addr]:port"
            host, _, port = server_text.rpartition(":")
            host = host.strip()
            if host.startswith("[") and host.endswith("]"):
                host = host[1:-1]
            try:
                key = (host, int(port))
            except ValueError:
                continue
            if key in by_host:
                picked.append(by_host[key])
        return picked

    def flash(msg):
        """在状态栏短暂提示一条信息, 然后恢复原状态。"""
        prev = (status.cget("text"), status.cget("bg"), status.cget("fg"))
        status.configure(text=msg, bg="#d7f5dd", fg="#0f5323")

        def restore():
            try:
                status.configure(text=prev[0], bg=prev[1], fg=prev[2])
            except tk.TclError:
                pass
        aid = root.after(2600, restore)
        pending_after["ids"].add(aid)

    def copy_selected():
        """复制选中行的服务器地址 (不含端口, 每行一个域名)。"""
        picked = selected_servers()
        if not picked:
            messagebox.showinfo("提示", "请先在表格里选中一行\n"
                                        "支持多选: Ctrl+点击 或 Shift+点击")
            return
        text = "\n".join(r.host for r in picked)
        root.clipboard_clear()
        root.clipboard_append(text)
        flash("已复制 %d 个地址: %s" % (len(picked), text.replace("\n", ", ")))

    def copy_selected_with_port():
        """复制选中行的服务器地址 (含端口)。"""
        picked = selected_servers()
        if not picked:
            messagebox.showinfo("提示", "请先在表格里选中一行")
            return
        text = "\n".join(format_server_line(r.host, r.port) for r in picked)
        root.clipboard_clear()
        root.clipboard_append(text)
        flash("已复制 %d 个地址: %s" % (len(picked), text.replace("\n", ", ")))

    def copy_selected_url():
        """复制选中行的 stun: URL 格式 (不含端口)。"""
        picked = selected_servers()
        if not picked:
            messagebox.showinfo("提示", "请先在表格里选中一行")
            return
        text = "\n".join(stun_url(r.host, r.port, keep_port=False) for r in picked)
        root.clipboard_clear()
        root.clipboard_append(text)
        flash("已复制: %s" % text.replace("\n", ", "))

    def copy_selected_url_with_port():
        """复制选中行的 stun: URL 格式 (含端口)。"""
        picked = selected_servers()
        if not picked:
            messagebox.showinfo("提示", "请先在表格里选中一行")
            return
        text = "\n".join(stun_url(r.host, r.port, keep_port=True) for r in picked)
        root.clipboard_clear()
        root.clipboard_append(text)
        flash("已复制: %s" % text.replace("\n", ", "))

    def copy_config():
        """把选中的服务器 (未选中则取最快 3 个) 导出成 WebRTC 配置。"""
        picked = selected_servers()
        if picked:
            cfg = build_webrtc_config(picked, len(picked))
        else:
            if not state["results"]:
                messagebox.showinfo("提示", "还没有测试结果")
                return
            cfg = build_webrtc_config(state["results"], 3)
        root.clipboard_clear()
        root.clipboard_append(cfg)
        flash("已复制 WebRTC 配置")
        messagebox.showinfo("已复制", cfg)

    def show_context_menu(event):
        """右键菜单: 复制选中行的各种形式。"""
        row = tree.identify_row(event.y)
        if row:
            tree.selection_set(row)
        picked = selected_servers()
        menu = tk.Menu(root, tearoff=0)
        if picked:
            menu.add_command(label="复制地址 (%d 个)" % len(picked), command=copy_selected)
            menu.add_command(label="复制地址 (含端口)", command=copy_selected_with_port)
            menu.add_command(label="复制 stun: 链接", command=copy_selected_url)
            menu.add_command(label="复制 stun: 链接 (含端口)", command=copy_selected_url_with_port)
            menu.add_command(label="复制 WebRTC 配置", command=copy_config)
            menu.add_separator()
            menu.add_command(label="复制公网 IP", command=copy_public_ip)
            # 非标准端口的服务器, 去掉端口会连不上, 明确提示
            odd = [r for r in picked if r.port != DEFAULT_STUN_PORT]
            if odd:
                ports = ", ".join(format_server_line(r.host, r.port) for r in odd[:3])
                menu.add_separator()
                menu.add_command(
                    label="⚠ %d 个使用非标准端口, 需保留端口" % len(odd),
                    state="disabled")
                menu.add_command(label="   例: %s" % ports, state="disabled")
        else:
            menu.add_command(label="请先选中一行", state="disabled")
        menu.add_separator()
        menu.add_command(label="用选中项过滤", command=filter_by_selection)
        menu.post(event.x_root, event.y_root)

    def copy_public_ip():
        """复制选中行的公网 IP。"""
        picked = [r for r in selected_servers() if r.public_ip]
        if not picked:
            messagebox.showinfo("提示", "选中的行没有公网 IP 信息")
            return
        text = "\n".join(r.public_ip for r in picked)
        root.clipboard_clear()
        root.clipboard_append(text)
        flash("已复制公网 IP: %s" % text.replace("\n", ", "))

    def filter_by_selection():
        """把选中项的域名填进过滤框。"""
        picked = selected_servers()
        if not picked:
            return
        var_filter.set(picked[0].host)
        flash("已按 %s 过滤" % picked[0].host)

    btn_start.configure(command=start_test)
    btn_stop.configure(command=stop_test)
    btn_update.configure(command=update_list)
    btn_manage.configure(command=open_list)
    btn_csv.configure(command=do_export_csv)
    btn_html.configure(command=do_export_html)
    btn_cfg.configure(command=copy_config)
    btn_copy.configure(command=copy_selected)
    btn_copy_url.configure(command=copy_selected_url)

    def on_double_click(event):
        """双击: 先确保双击的那一行被选中, 再复制它的地址。"""
        row = tree.identify_row(event.y)
        if row:
            tree.selection_set(row)
        copy_selected()

    tree.bind("<Double-1>", on_double_click)
    tree.bind("<Control-c>", lambda e: copy_selected())
    tree.bind("<Button-3>", lambda e: show_context_menu(e))

    servers_now, invalid_now = load_servers_report(args.list)
    state["invalid"] = invalid_now
    status.configure(text="就绪 · 已加载 %d 个服务器%s"
                     % (len(servers_now),
                        "   ⚠ %d 条无法识别 (点「列表管理」查看)" % len(invalid_now)
                        if invalid_now else ""))

    def on_close():
        """关窗口前先取消还挂着的定时器, 免得 Tcl 报 invalid command name。"""
        for aid in list(pending_after["ids"]):
            try:
                root.after_cancel(aid)
            except tk.TclError:
                pass
        pending_after["ids"].clear()
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", on_close)

    # 自动化测试用的钩子 (正常使用时不受影响)
    root.stun_test_hooks = {
        "root": root, "tree": tree, "state": state,
        "refresh_table": refresh_table,
        "copy_selected": copy_selected,
        "copy_selected_with_port": copy_selected_with_port,
        "copy_selected_url": copy_selected_url,
        "copy_selected_url_with_port": copy_selected_url_with_port,
        "var_kind": var_kind, "var_family": var_family,
        "start_test": start_test,
        "on_close": on_close,
        "open_list": open_list,
        "list_path": list_path,
    }
    if args.gui_auto_start:
        root.after(600, start_test)
    root.mainloop()
    return 0


# --------------------------------------------------------------------------
def parse_dns_option(value: Optional[str]) -> Optional[List[str]]:
    """把 --dns 参数转成 DNS 服务器列表; None/空 表示使用系统解析。"""
    if not value:
        return None
    if value.lower() in ("system", "sys", "系统"):
        return None
    servers = [item.strip() for item in value.replace(";", ",").split(",") if item.strip()]
    return servers or None


def parse_args(argv=None):
    ap = argparse.ArgumentParser(description="STUN 服务器延迟测试工具")
    ap.add_argument("--cli", action="store_true", help="命令行模式 (默认弹出图形界面)")
    ap.add_argument("--list", default=None, help="服务器列表文件路径")
    ap.add_argument("--workers", type=int, default=64, help="并发线程数 (默认 64)")
    ap.add_argument("--samples", type=int, default=3, help="每个服务器采样次数 (默认 3)")
    ap.add_argument("--timeout", type=float, default=2.0, help="单次超时秒数 (默认 2.0)")
    ap.add_argument("--interval", type=float, default=0.15, help="采样间隔秒数 (默认 0.15)")
    ap.add_argument("--dns", default=None,
                    help="指定 DNS 服务器, 逗号分隔 (如 223.5.5.5,119.29.29.29); 默认用系统 DNS")
    ap.add_argument("--family", choices=["all", "ipv4", "ipv6"], default="all",
                    help="连接通道: all=混合(域名优先 A 记录) / ipv4=仅 IPv4 / ipv6=仅 IPv6")
    ap.add_argument("--kind", choices=["all", "ipv4", "ipv6", "domain"], default="all",
                    help="条目类型: all=全部 / ipv4=IPv4 地址 / ipv6=IPv6 地址 / domain=域名")
    ap.add_argument("--export-csv", default=None, help="把结果导出为 CSV")
    ap.add_argument("--export-html", default=None, help="把结果导出为 HTML 报告")
    ap.add_argument("--print-config", action="store_true", help="打印最快的 WebRTC 配置")
    ap.add_argument("--config-count", type=int, default=3, help="配置里包含几个服务器")
    ap.add_argument("--update-list", action="store_true", help="从网上更新服务器列表")
    ap.add_argument("--gui-auto-start", action="store_true",
                    help=argparse.SUPPRESS)  # 内部: GUI 启动后自动开始测试
    ap.add_argument("--gui-auto-export", default=None,
                    help=argparse.SUPPRESS)  # 内部: GUI 测试完成后自动导出 HTML
    ap.add_argument("--gui-auto-exit", action="store_true",
                    help=argparse.SUPPRESS)  # 内部: GUI 测试完成后自动退出
    return ap.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    if args.cli or args.update_list:
        return cli_run(args)
    try:
        return run_gui(args)
    except Exception as exc:  # noqa: BLE001
        print("图形界面启动失败: %s" % exc)
        return cli_run(args)


if __name__ == "__main__":
    sys.exit(main())
