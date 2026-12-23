"""
DNS数据包发送器和响应分析器
支持UDP/TCP发送，捕获响应，分析异常行为
"""
import socket
import time
import threading
import struct
from typing import Dict, List, Tuple, Optional, Any, Union
from dataclasses import dataclass
from enum import Enum
import dns.message
import dns.query
import dns.resolver
import dns.exception
import pandas as pd
from tqdm import tqdm
from dns_psm import DNSProtocolSpecModel
from dns_seed_generator import DNSPacketBuilder, DNSSeedGenerator, MalformedGenerator
from ana.raw_dns_parser import RawDNSParser


class ResponseType(Enum):
    """响应类型枚举"""
    NORMAL = "normal"
    ERROR_RCODE = "error_rcode"  
    TIMEOUT = "timeout"
    CONNECTION_ERROR = "connection_error"
    MALFORMED_RESPONSE = "malformed_response"
    SEMANTIC_ERROR = "semantic_error"
    UNEXPECTED_BEHAVIOR = "unexpected_behavior"


@dataclass
class DNSTestResult:
    """DNS测试结果"""
    packet_id: str
    packet_description: str
    packet_size: int
    target_server: str
    protocol: str  # UDP/TCP
    
    # 时间测量
    send_time: float

    unique_id: Optional[str] = None
    send_packet: Optional[str] = None
    response_time: Optional[float] = None
    total_time: Optional[float] = None
    
    # 响应信息
    response_addr: Optional[str] = None
    response_packet: Optional[str] = None
    response_type: ResponseType = ResponseType.NORMAL
    response_data: Optional[bytes] = None
    response_size: Optional[int] = None
    
    # DNS解析结果
    rcode: Optional[int] = None
    rcode_name: Optional[str] = None
    flags: Optional[Dict[str, bool]] = None
    question_count: Optional[int] = None
    answer_count: Optional[int] = None
    authority_count: Optional[int] = None
    additional_count: Optional[int] = None
    
    # 错误信息
    error_message: Optional[str] = None
    exception_type: Optional[str] = None
    
    # 分析结果
    # is_interesting: bool = False
    # interest_reason: Optional[str] = None
    # security_implications: List[str] = None
    
    # def __post_init__(self):
    #     if self.security_implications is None:
    #         self.security_implications = []


class DNSPacketSender:
    """DNS数据包发送器"""
    
    def __init__(self, timeout: float = 5.0, max_retries: int = 3):
        self.timeout = timeout
        self.max_retries = max_retries
        self.sent_packets = 0
        self.successful_responses = 0
        self.timeouts = 0
        self.errors = 0
    
    def send_udp(self, packet: bytes, server: str, port: int = 53) -> DNSTestResult:
        """通过UDP发送DNS数据包"""
        result = DNSTestResult(
            packet_id=f"udp_{self.sent_packets}",
            packet_description="UDP DNS packet",
            packet_size=len(packet),
            target_server=f"{server}:{port}",
            protocol="UDP",
            send_time=time.time()
        )
        try:
            #result.send_packet = str(dns.message.from_wire(packet))
            result.send_packet = RawDNSParser(packet).parse() 

        except Exception as e:
            result.send_packet = 'not format'
            print(e)
        
        self.sent_packets += 1
        
        try:
            # 创建UDP socket
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(self.timeout)
            
            start_time = time.time()
            sock.sendto(packet, (server, port))
            
            try:
                response_data, addr = sock.recvfrom(65535)
                result.response_addr = sock.getsockname()[1]
                end_time = time.time()
                result.response_time = end_time
                result.total_time = end_time - start_time
                result.response_data = response_data
                result.response_size = len(response_data)
                result.response_type = ResponseType.NORMAL
                
                self.successful_responses += 1
                
            except socket.timeout:
                result.response_type = ResponseType.TIMEOUT
                result.total_time = self.timeout
                result.error_message = "Socket timeout"
                self.timeouts += 1
            
            finally:
                sock.close()
        
        except Exception as e:
            result.response_type = ResponseType.CONNECTION_ERROR
            result.error_message = str(e)
            result.exception_type = type(e).__name__
            self.errors += 1
        
        return result
    
    def send_fragmented_packets(self, fragments: List[bytes], server: str, port: int = 53) -> DNSTestResult:
        """发送分片数据包"""
        # 计算总大小，处理不同类型的fragment
        total_size = 0
        for frag in fragments:
            if isinstance(frag, bytes):
                total_size += len(frag)
            else:
                # scapy packet对象
                total_size += len(bytes(frag))
        
        result = DNSTestResult(
            packet_id=f"frag_{self.sent_packets}",
            packet_description=f"Fragmented DNS packet ({len(fragments)} fragments)",
            packet_size=total_size,
            target_server=f"{server}:{port}",
            protocol="UDP_FRAGMENTED",
            send_time=time.time()
        )
        
        # 设置发送的数据包信息
        result.send_packet = f"Fragmented packet: {len(fragments)} fragments, total size: {result.packet_size} bytes"
        
        self.sent_packets += 1
        
        try:
            # 获取发送分片时使用的源端口并预先绑定监听socket
            source_port = None
            listen_sock = None
            
            if fragments:
                from scapy.all import UDP
                if UDP in fragments[0]:
                    source_port = fragments[0][UDP].sport
                    try:
                        listen_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                        listen_sock.settimeout(self.timeout)
                        listen_sock.bind((server, source_port))
                        print(f"=======预先绑定监听端口: {source_port}")
                    except OSError as e:
                        print(f"=======无法绑定到端口 {source_port}: {e}")
                        if listen_sock:
                            listen_sock.close()
                            listen_sock = None
            
            start_time = time.time()
            
            # 发送所有分片
            for i, fragment in enumerate(fragments):
                try:
                    # 检查fragment类型，如果是bytes则转换为scapy packet
                    if isinstance(fragment, bytes):
                        # 尝试解析为scapy packet
                        try:
                            from scapy.all import IP
                            packet = IP(fragment)
                        except:
                            print(f"无法解析分片 {i+1} 为有效的IP数据包")
                            continue
                    else:
                        packet = fragment
                    
                    from scapy.all import send
                    send(packet, verbose=False, iface='en0')
                    time.sleep(0.001)  # 分片间的小延迟
                except Exception as e:
                    print(f"发送分片 {i+1} 错误: {e}")
                    result.response_type = ResponseType.CONNECTION_ERROR
                    result.error_message = f"发送分片 {i+1} 失败: {e}"
                    result.exception_type = type(e).__name__
                    self.errors += 1
                    return result
            
            # 尝试接收响应 (注意：分片攻击可能不会有正常响应)
            try:
                if listen_sock:
                    # 使用预先绑定的socket监听响应
                    try:
                        response_data, addr = listen_sock.recvfrom(65535)
                        end_time = time.time()
                        result.response_time = end_time
                        result.total_time = end_time - start_time
                        result.response_data = response_data
                        result.response_size = len(response_data)
                        result.response_type = ResponseType.NORMAL
                        result.response_addr = listen_sock.getsockname()[1]
                        
                        self.successful_responses += 1
                        print(f"收到响应: {len(response_data)} 字节，来自 {addr}")
                        
                    except socket.timeout:
                        result.response_type = ResponseType.TIMEOUT
                        result.total_time = self.timeout
                        result.error_message = "Fragment response timeout (expected for fragmentation attacks)"
                        result.response_addr = listen_sock.getsockname()[1]  # 记录监听端口
                        self.timeouts += 1
                    
                    finally:
                        listen_sock.close()
                else:
                    # 如果没有预先绑定的socket，创建一个临时的
                    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    sock.settimeout(self.timeout)
                    sock.bind(('', 0))  # 随机端口
                    
                    try:
                        response_data, addr = sock.recvfrom(65535)
                        end_time = time.time()
                        result.response_time = end_time
                        result.total_time = end_time - start_time
                        result.response_data = response_data
                        result.response_size = len(response_data)
                        result.response_type = ResponseType.NORMAL
                        result.response_addr = sock.getsockname()[1]
                        
                        self.successful_responses += 1
                        
                    except socket.timeout:
                        result.response_type = ResponseType.TIMEOUT
                        result.total_time = self.timeout
                        result.error_message = "Fragment response timeout (expected for fragmentation attacks)"
                        self.timeouts += 1
                    
                    finally:
                        sock.close()
                    
            except Exception as e:
                # 对于分片攻击，无响应是正常的
                print(e)
                result.response_type = ResponseType.TIMEOUT
                result.total_time = time.time() - start_time
                result.error_message = f"Fragment response handling: {e}"
                
        except Exception as e:
            result.response_type = ResponseType.CONNECTION_ERROR
            result.error_message = str(e)
            result.exception_type = type(e).__name__
            self.errors += 1
            print(e)
        
        return result
    
    def send_tcp(self, packet: bytes, server: str, port: int = 53) -> DNSTestResult:
        """通过TCP发送DNS数据包"""
        result = DNSTestResult(
            packet_id=f"tcp_{self.sent_packets}",
            packet_description="TCP DNS packet",
            packet_size=len(packet),
            target_server=f"{server}:{port}",
            protocol="TCP",
            send_time=time.time()
        )
        
        self.sent_packets += 1
        
        try:
            # TCP需要在数据包前加上长度字段
            tcp_packet = struct.pack("!H", len(packet)) + packet
            
            # 创建TCP socket
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            
            start_time = time.time()
            sock.connect((server, port))
            sock.send(tcp_packet)
            
            try:
                # 先读取长度字段
                length_data = sock.recv(2)
                if len(length_data) == 2:
                    response_length = struct.unpack("!H", length_data)[0]
                    response_data = sock.recv(response_length)
                    end_time = time.time()
                    
                    result.response_time = end_time
                    result.total_time = end_time - start_time
                    result.response_data = response_data
                    result.response_size = len(response_data)
                    result.response_type = ResponseType.NORMAL
                    
                    self.successful_responses += 1
                else:
                    result.response_type = ResponseType.MALFORMED_RESPONSE
                    result.error_message = "Incomplete length field"
            
            except socket.timeout:
                result.response_type = ResponseType.TIMEOUT
                result.total_time = self.timeout
                result.error_message = "Socket timeout"
                self.timeouts += 1
            
            finally:
                sock.close()
        
        except Exception as e:
            result.response_type = ResponseType.CONNECTION_ERROR
            result.error_message = str(e)
            result.exception_type = type(e).__name__
            self.errors += 1
        
        return result
    
    def get_stats(self) -> Dict[str, int]:
        """获取发送统计信息"""
        return {
            "sent_packets": self.sent_packets,
            "successful_responses": self.successful_responses,
            "timeouts": self.timeouts,
            "errors": self.errors,
            "success_rate": (self.successful_responses / max(self.sent_packets, 1)) * 100
        }


class DNSResponseAnalyzer:
    """DNS响应分析器"""
    
    def __init__(self):
        self.rcode_names = {
            0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN",
            4: "NOTIMP", 5: "REFUSED", 6: "YXDOMAIN", 7: "YXRRSET",
            8: "NXRRSET", 9: "NOTAUTH", 10: "NOTZONE", 16: "BADVERS",
            17: "BADKEY", 18: "BADTIME", 19: "BADMODE", 20: "BADNAME",
            21: "BADALG", 22: "BADTRUNC", 23: "BADCOOKIE"
        }
        
        self.interesting_rcodes = {1, 2, 5, 4}  # FORMERR, SERVFAIL, REFUSED, NOTIMP
    
    def analyze_response(self, result: DNSTestResult) -> DNSTestResult:
        """分析DNS响应"""
        if result.response_data is None:
            #return self._analyze_no_response(result)
            return result
        
        try:
            # 解析DNS响应 (使用原始字节解析器)
            parser = RawDNSParser(result.response_data)
            response = parser.parse()  # 返回完整字典用于后续处理

            # 保存易读的字符串格式到response_packet (用于CSV查看)
            result.response_packet = parser.parse() 

            # 提取基本信息 (从字典中获取)
            header = response.get('header', {})

            # 解析rcode (格式: "4 (NOTIMP)")
            rcode_str = header.get('rcode', '0')
            if isinstance(rcode_str, str):
                result.rcode = int(rcode_str.split()[0])
            else:
                result.rcode = rcode_str
            result.rcode_name = self.rcode_names.get(result.rcode, f"UNKNOWN({result.rcode})")

            # 获取计数
            result.question_count = header.get('qdcount', 0)
            result.answer_count = header.get('ancount', 0)
            result.authority_count = header.get('nscount', 0)
            result.additional_count = header.get('arcount', 0)

            # 提取标志位 (从字典中解析)
            result.flags = {
                "QR": header.get('qr', '0').startswith('1'),
                "AA": header.get('aa', '0').startswith('1'),
                "TC": header.get('tc', '0').startswith('1'),
                "RD": header.get('rd', '0').startswith('1'),
                "RA": header.get('ra', '0').startswith('1'),
                "AD": False,  # RawDNSParser暂不支持AD/CD
                "CD": False,
            }
            
            # 分析是否有趣
            #result = self._analyze_interest(result)
            
        except Exception as e:
            result.response_type = ResponseType.MALFORMED_RESPONSE
            result.error_message = f"DNS parsing error: {str(e)}"
            result.exception_type = type(e).__name__
            # result.is_interesting = True
            # result.interest_reason = "响应数据包格式错误，无法解析"
            # result.security_implications.append("可能触发解析器错误处理逻辑")
        
        return result
    
    def _analyze_no_response(self, result: DNSTestResult) -> DNSTestResult:
        """分析无响应的情况"""
        if result.response_type == ResponseType.TIMEOUT:
            result.is_interesting = True
            result.interest_reason = "请求超时，可能存在DoS风险"
            result.security_implications.extend([
                "可能导致资源耗尽",
                "潜在的拒绝服务攻击向量"
            ])
        elif result.response_type == ResponseType.CONNECTION_ERROR:
            result.is_interesting = True
            result.interest_reason = f"连接错误: {result.error_message}"
            result.security_implications.append("可能触发网络层异常处理")
        
        return result
    
    def _analyze_interest(self, result: DNSTestResult) -> DNSTestResult:
        """分析响应的兴趣程度"""
        interest_reasons = []
        security_implications = []
        
        # 检查错误RCODE
        if result.rcode in self.interesting_rcodes:
            interest_reasons.append(f"返回错误RCODE: {result.rcode_name}")
            security_implications.append("服务器识别出格式错误或策略违规")
        
        # 检查异常的响应时间
        if result.total_time and result.total_time > 2.0:
            interest_reasons.append(f"响应时间异常: {result.total_time:.2f}s")
            security_implications.append("可能导致性能问题或资源消耗")
        
        # 检查标志位异常
        if result.flags:
            if not result.flags.get("QR", False):
                interest_reasons.append("响应报文QR标志未设置")
                security_implications.append("违反DNS协议规范")
            
            if result.flags.get("TC", False) and result.response_size and result.response_size < 512:
                interest_reasons.append("TC标志设置但响应未截断")
                security_implications.append("标志位设置不一致")
        
        # 检查计数字段异常
        if (result.question_count or 0) > 1:
            interest_reasons.append(f"异常的Question数量: {result.question_count}")
            security_implications.append("可能触发多查询处理逻辑")
        
        # 检查语义错误
        if result.rcode == 0 and (result.answer_count or 0) == 0:
            # NOERROR但无答案，可能存在语义问题
            interest_reasons.append("RCODE=NOERROR但无Answer记录")
            security_implications.append("可能存在策略执行错误")
        
        # 设置兴趣度
        if interest_reasons:
            result.is_interesting = True
            result.interest_reason = "; ".join(interest_reasons)
            result.security_implications.extend(security_implications)
        
        return result
    
    def generate_report(self, results: List[DNSTestResult]) -> Dict[str, Any]:
        """生成分析报告"""
        total_tests = len(results)
        interesting_tests = [r for r in results if r.is_interesting]
        
        # 按响应类型分组
        response_types = {}
        for result in results:
            resp_type = result.response_type.value
            response_types[resp_type] = response_types.get(resp_type, 0) + 1
        
        # 按RCODE分组
        rcodes = {}
        for result in results:
            if result.rcode is not None:
                rcode_name = result.rcode_name or f"UNKNOWN({result.rcode})"
                rcodes[rcode_name] = rcodes.get(rcode_name, 0) + 1
        
        # 安全影响统计
        security_implications = {}
        for result in interesting_tests:
            for implication in result.security_implications:
                security_implications[implication] = security_implications.get(implication, 0) + 1
        
        # 性能统计
        response_times = [r.total_time for r in results if r.total_time is not None]
        avg_response_time = sum(response_times) / len(response_times) if response_times else 0
        
        return {
            "summary": {
                "total_tests": total_tests,
                "interesting_tests": len(interesting_tests),
                "interest_rate": (len(interesting_tests) / max(total_tests, 1)) * 100,
                "avg_response_time": avg_response_time,
                "timeout_rate": (response_types.get("timeout", 0) / max(total_tests, 1)) * 100
            },
            "response_types": response_types,
            "rcodes": rcodes,
            "security_implications": security_implications,
            "interesting_samples": [
                {
                    "packet_id": r.packet_id,
                    "description": r.packet_description,
                    "reason": r.interest_reason,
                    "rcode": r.rcode_name,
                    "response_time": r.total_time,
                    "security_implications": r.security_implications
                }
                for r in interesting_tests[:10]  # 显示前10个有趣的样本
            ]
        }


class DNSFuzzer:
    """DNS模糊测试器主类"""
    
    def __init__(self, target_servers: List[str], timeout: float = 5.0):
        self.target_servers = target_servers
        self.sender = DNSPacketSender(timeout=timeout)
        self.analyzer = DNSResponseAnalyzer()
        self.results = []
    
    def test_packet(self, packet_or_fragments, unique_id, description: str, port: int = 53, use_tcp: bool = False) -> List[DNSTestResult]:
        """测试单个数据包或分片数据包"""
        test_results = []
        
        # 检查是否为分片数据包（List[bytes]）
        is_fragmented = isinstance(packet_or_fragments, list) and len(packet_or_fragments) > 1
        print(is_fragmented)
        
        for server in self.target_servers:
            try:
                if is_fragmented:
                    # 发送分片数据包‘
                    print(f"发送分片数据包: {len(packet_or_fragments)} 个")
                    result = self.sender.send_fragmented_packets(packet_or_fragments, server, port)
                else:
                    # 发送单个数据包
                    packet = packet_or_fragments if isinstance(packet_or_fragments, bytes) else packet_or_fragments[0]
                    if use_tcp:
                        result = self.sender.send_tcp(packet, server, port)
                    else:
                        result = self.sender.send_udp(packet, server, port)
                
                result.unique_id = unique_id
                result.packet_description = description
                
                # 分析响应
                result = self.analyzer.analyze_response(result)
                
                test_results.append(result)
                self.results.append(result)
                
            except Exception as e:
                print(f"测试服务器 {server} 时出错: {e}")
        
        return test_results
    
    def test_corpus(self, corpus: List[Tuple[bytes, str]], use_tcp: bool = False, 
                   max_tests: Optional[int] = None) -> List[DNSTestResult]:
        """测试整个种子语料库"""
        print(f"开始测试 {len(corpus)} 个畸形DNS数据包...")
        print(f"目标服务器: {', '.join(self.target_servers)}")
        print(f"协议: {'TCP' if use_tcp else 'UDP'}")
        
        all_results = []
        test_count = 0
        max_tests = max_tests or len(corpus)
        
        for packet, description in corpus:
            if test_count >= max_tests:
                break
            
            print(f"测试 {test_count + 1}/{min(max_tests, len(corpus))}: {description}")
            
            results = self.test_packet(packet, description, use_tcp)
            all_results.extend(results)
            
            test_count += 1
            
            # 显示有趣的结果
            interesting_results = [r for r in results if r.is_interesting]
            if interesting_results:
                print(f"  发现 {len(interesting_results)} 个有趣的响应!")
                for result in interesting_results:
                    print(f"    {result.target_server}: {result.interest_reason}")
        
        return all_results
    
    def get_comprehensive_report(self) -> Dict[str, Any]:
        """获取综合测试报告"""
        if not self.results:
            return {"error": "没有测试结果"}
        
        report = self.analyzer.generate_report(self.results)
        
        # 添加发送器统计
        sender_stats = self.sender.get_stats()
        report["sender_stats"] = sender_stats
        
        # 按服务器分组的结果
        server_results = {}
        for result in self.results:
            server = result.target_server
            if server not in server_results:
                server_results[server] = []
            server_results[server].append(result)
        
        server_summary = {}
        for server, results in server_results.items():
            interesting_count = sum(1 for r in results if r.is_interesting)
            server_summary[server] = {
                "total_tests": len(results),
                "interesting_tests": interesting_count,
                "interest_rate": (interesting_count / len(results)) * 100,
                "avg_response_time": sum(r.total_time for r in results if r.total_time) / len(results)
            }
        
        report["server_summary"] = server_summary
        
        return report
    
    def save_results(self, filename: str):
        """保存测试结果"""
        import json
        import pickle
        
        # 保存详细结果(pickle格式)
        with open(f"{filename}.pkl", 'wb') as f:
            pickle.dump(self.results, f)
        
        # 保存报告(JSON格式)
        report = self.get_comprehensive_report()
        with open(f"{filename}_report.json", 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2, ensure_ascii=False, default=str)
        
        print(f"测试结果已保存到 {filename}.pkl 和 {filename}_report.json")


def ana_test(target_servers):
   
    
    # 创建测试器
    fuzzer = DNSFuzzer(target_servers, timeout=3.0)

    seed_generator = MalformedGenerator(DNSProtocolSpecModel())
    multi_generator = DNSSeedGenerator()
    
    # 获取目标服务器进行分片测试
    #target_server = target_servers[0] if target_servers else "8.8.8.8"
    fragments = seed_generator.generate_fragmented_query(target_ip='127.0.0.1')

    # results = fuzzer.test_packet(fragments, 'generate_fragmented_query','',  port=55003,
    #                                        use_tcp=False)
    # print(results)
    
    for target_server in target_servers:
        packet = seed_generator.generate_huge_qdcount(target_ip=target_server)
        print(packet)
        #packet = multi_generator._generate_state_machine_attack(target_ip=target_server)
        results = fuzzer.test_packet(packet, '','', 55003,
                                                use_tcp=False)
        print(results)
    #     if results:
    #         print('**testing', target_server,f'packet_size: {results[0].packet_size}',f'response_type: {results[0].response_type}',
    #          f'response_size: {results[0].response_size}',f'rcode_name: {results[0].rcode_name}')    
    #         # print(f'protocol: {results[0].protocol}')
    #         #print(results[0].send_packet)                           
    #         print(results[0].response_packet)
            
    #         return {'target_server': target_server,'packet_size': results[0].packet_size,
    #          'response_size': results[0].response_size,'response_packet': results[0].response_packet,
    #          'rcode_name': results[0].rcode_name}
    #     else:
    #         return None
