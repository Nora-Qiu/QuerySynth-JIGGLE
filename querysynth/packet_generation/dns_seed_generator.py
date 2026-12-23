"""
DNS种子语料生成器
基于PSM模型系统性地生成畸形DNS数据包
"""
import string
import struct
import random
import socket
from typing import List, Dict, Any, Optional, Tuple, Union

from dns.resolver import override_system_resolver
from dns_psm import DNSProtocolSpecModel, ViolationType, FieldType
import itertools


class DNSPacketBuilder:
    """DNS数据包构建器"""
    
    def __init__(self):
        self.header = bytearray(12)  # DNS Header 12 bytes
        self.question = bytearray()
        self.answer = bytearray()
        self.authority = bytearray()
        self.additional = bytearray()
    
    def set_header_field(self, field_name: str, value: int, bit_offset: int, bit_length: int):
        """设置头部字段值"""
        if field_name in ["ID", "QDCOUNT", "ANCOUNT", "NSCOUNT", "ARCOUNT"]:
            # 16位字段
            offset = {"ID": 0, "QDCOUNT": 4, "ANCOUNT": 6, "NSCOUNT": 8, "ARCOUNT": 10}[field_name]
            struct.pack_into("!H", self.header, offset, value)
        else:
            # 位字段处理
            byte_offset = bit_offset // 8
            bit_pos = bit_offset % 8
            
            # 清除原有位
            mask = ((1 << bit_length) - 1) << (8 - bit_pos - bit_length)
            self.header[byte_offset] &= ~mask
            
            # 设置新值
            self.header[byte_offset] |= (value << (8 - bit_pos - bit_length))
    
    def encode_domain_name(self, domain: str, allow_compression: bool = True) -> bytearray:
        """编码域名"""
        if not domain or domain == ".":
            return bytearray([0])  # Root domain
        
        labels = domain.rstrip('.').split('.')
        encoded = bytearray()
        
        for label in labels:
            if len(label) > 63:
                raise ValueError(f"Label too long: {label}")
            encoded.append(len(label))
            encoded.extend(label.encode('ascii'))
        
        encoded.append(0)  # End of domain
        return encoded
    
    def build_packet(self) -> bytes:
        """构建完整的DNS数据包"""
        packet = bytes(self.header)
        packet += bytes(self.question)
        packet += bytes(self.answer)
        packet += bytes(self.authority)
        packet += bytes(self.additional)
        return packet


class MalformedGenerator:
    """畸形数据包生成器"""
    
    def __init__(self, psm: DNSProtocolSpecModel):
        self.psm = psm
        self.builder = DNSPacketBuilder()
    
    def create_padding(self, padding_size: int) -> bytearray:
        opt_record = bytearray()
        opt_record.append(0)  # Root domain
        opt_record.extend(struct.pack("!H", 41))  # OPT type
        opt_record.extend(struct.pack("!H", 65535))  # UDP size
        opt_record.extend(struct.pack("!L", 0))
        opt_record.extend(struct.pack("!L", 0))

        padding_size = padding_size
        padding_data = bytearray()
        padding_data.extend(struct.pack("!HH", 12, padding_size))  # Padding option
        padding_data.extend(b"\x00" * padding_size)
        
        opt_record.extend(struct.pack("!H", len(padding_data)))
        opt_record.extend(padding_data)
        
        return opt_record
    
    def generate_nonzero_z(self, **kwargs) -> bytes:
        """生成Z字段非零的数据包"""
        builder = DNSPacketBuilder()
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)  # Query
        builder.set_header_field("Opcode", 0, 17, 4)  # Standard query
        builder.set_header_field("AA", 0, 21, 1)
        builder.set_header_field("TC", 0, 22, 1)
        builder.set_header_field("RD", 1, 23, 1)
        builder.set_header_field("RA", 0, 24, 1)
        # 违规: Z字段设置为非零值
        builder.set_header_field("Z", random.randint(1, 7), 25, 3)
        builder.set_header_field("RCODE", 0, 28, 4)
        builder.set_header_field("QDCOUNT", 1, 32, 16)
        builder.set_header_field("ANCOUNT", 0, 48, 16)
        builder.set_header_field("NSCOUNT", 0, 64, 16)
        builder.set_header_field("ARCOUNT", 0, 80, 16)
        
        # 添加正常的Question部分
        builder.question = builder.encode_domain_name("example.com")
        builder.question.extend(struct.pack("!HH", 1, 1))  # A record, IN class

        builder.additional = self.create_padding(300)
        
        return builder.build_packet()
    
    def generate_query_with_aa(self, **kwargs) -> bytes:
        """生成查询报文中设置AA标志的数据包"""
        builder = DNSPacketBuilder()
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)  # Query
        builder.set_header_field("Opcode", 0, 17, 4)
        # 违规: 查询报文中设置AA标志
        builder.set_header_field("AA", 1, 21, 1)
        builder.set_header_field("TC", 0, 22, 1)
        builder.set_header_field("RD", 1, 23, 1)
        builder.set_header_field("RA", 0, 24, 1)
        builder.set_header_field("Z", 0, 25, 3)
        builder.set_header_field("RCODE", 0, 28, 4)
        builder.set_header_field("QDCOUNT", 1, 32, 16)
        builder.set_header_field("ANCOUNT", 0, 48, 16)
        builder.set_header_field("NSCOUNT", 0, 64, 16)
        builder.set_header_field("ARCOUNT", 0, 80, 16)
        
        builder.question = builder.encode_domain_name("example.com")
        builder.question.extend(struct.pack("!HH", 1, 1))
        
        builder.additional = self.create_padding(300)

        return builder.build_packet()
    
    def generate_query_with_ra(self, **kwargs) -> bytes:
        """生成查询报文中设置RA标志的数据包"""
        builder = DNSPacketBuilder()
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)
        builder.set_header_field("Opcode", 0, 17, 4)
        builder.set_header_field("AA", 0, 21, 1)
        builder.set_header_field("TC", 0, 22, 1)
        builder.set_header_field("RD", 1, 23, 1)
        # 违规: 查询报文中设置RA标志
        builder.set_header_field("RA", 1, 24, 1)
        builder.set_header_field("Z", 0, 25, 3)
        builder.set_header_field("RCODE", 0, 28, 4)
        builder.set_header_field("QDCOUNT", 1, 32, 16)
        builder.set_header_field("ANCOUNT", 0, 48, 16)
        builder.set_header_field("NSCOUNT", 0, 64, 16)
        builder.set_header_field("ARCOUNT", 0, 80, 16)
        
        builder.question = builder.encode_domain_name("example.com")
        builder.question.extend(struct.pack("!HH", 1, 1))

        builder.additional = self.create_padding(300)
        
        return builder.build_packet()
    
    def generate_invalid_opcode(self, **kwargs) -> bytes:
        """生成无效Opcode的数据包"""
        builder = DNSPacketBuilder()
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)
        # 违规: 使用保留的Opcode值
        invalid_opcodes = [3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]
        builder.set_header_field("Opcode", random.choice(invalid_opcodes), 17, 4)
        builder.set_header_field("AA", 0, 21, 1)
        builder.set_header_field("TC", 0, 22, 1)
        builder.set_header_field("RD", 1, 23, 1)
        builder.set_header_field("RA", 0, 24, 1)
        builder.set_header_field("Z", 0, 25, 3)
        builder.set_header_field("RCODE", 0, 28, 4)
        builder.set_header_field("QDCOUNT", 1, 32, 16)
        builder.set_header_field("ANCOUNT", 0, 48, 16)
        builder.set_header_field("NSCOUNT", 0, 64, 16)
        builder.set_header_field("ARCOUNT", 0, 80, 16)
        
        builder.question = builder.encode_domain_name("example.com")
        builder.question.extend(struct.pack("!HH", 1, 1))

        builder.additional = self.create_padding(300)
        
        return builder.build_packet()
    
    def generate_query_with_rcode(self, **kwargs) -> bytes:
        """生成查询报文中非零RCODE的数据包"""
        builder = DNSPacketBuilder()
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)
        builder.set_header_field("Opcode", 0, 17, 4)
        builder.set_header_field("AA", 0, 21, 1)
        builder.set_header_field("TC", 0, 22, 1)
        builder.set_header_field("RD", 1, 23, 1)
        builder.set_header_field("RA", 0, 24, 1)
        builder.set_header_field("Z", 0, 25, 3)
        # 违规: 查询报文中设置非零RCODE
        error_codes = [1, 2, 3, 4, 5, 9, 10, 11]  # FORMERR, SERVFAIL, NXDOMAIN等
        builder.set_header_field("RCODE", random.choice(error_codes), 28, 4)
        builder.set_header_field("QDCOUNT", 1, 32, 16)
        builder.set_header_field("ANCOUNT", 0, 48, 16)
        builder.set_header_field("NSCOUNT", 0, 64, 16)
        builder.set_header_field("ARCOUNT", 0, 80, 16)
        
        builder.question = builder.encode_domain_name("example.com")
        builder.question.extend(struct.pack("!HH", 1, 1))

        builder.additional = self.create_padding(300)
        
        return builder.build_packet()
    
    def generate_mismatched_qdcount(self, **kwargs) -> bytes:
        """生成QDCOUNT与实际Question数量不匹配的数据包"""
        builder = DNSPacketBuilder()
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)
        builder.set_header_field("Opcode", 0, 17, 4)
        builder.set_header_field("AA", 0, 21, 1)
        builder.set_header_field("TC", 0, 22, 1)
        builder.set_header_field("RD", 1, 23, 1)
        builder.set_header_field("RA", 0, 24, 1)
        builder.set_header_field("Z", 0, 25, 3)
        builder.set_header_field("RCODE", 0, 28, 4)
        # 违规: QDCOUNT声明2个问题，但实际只有1个
        builder.set_header_field("QDCOUNT", 2, 32, 16)
        builder.set_header_field("ANCOUNT", 0, 48, 16)
        builder.set_header_field("NSCOUNT", 0, 64, 16)
        builder.set_header_field("ARCOUNT", 0, 80, 16)
        
        # 只添加一个Question，与QDCOUNT不匹配
        builder.question = builder.encode_domain_name("example.com")
        builder.question.extend(struct.pack("!HH", 1, 1))

        builder.additional = self.create_padding(300)
        
        return builder.build_packet()

    def generate_query_with_ancount(self, **kwargs) -> bytes:
        """生成查询报文中ANCOUNT非零的数据包"""
        builder = DNSPacketBuilder()
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)
        builder.set_header_field("Opcode", 0, 17, 4)
        builder.set_header_field("AA", 0, 21, 1)
        builder.set_header_field("TC", 0, 22, 1)
        builder.set_header_field("RD", 1, 23, 1)
        builder.set_header_field("RA", 0, 24, 1)
        builder.set_header_field("Z", 0, 25, 3)
        builder.set_header_field("RCODE", 0, 28, 4)
        builder.set_header_field("QDCOUNT", 1, 32, 16)
        # 违规: 查询报文中ANCOUNT非零
        builder.set_header_field("ANCOUNT", 10, 48, 16)
        builder.set_header_field("NSCOUNT", 0, 64, 16)
        builder.set_header_field("ARCOUNT", 0, 80, 16)
        
        builder.question = builder.encode_domain_name("example.com")
        builder.question.extend(struct.pack("!HH", 1, 1))

        builder.additional = self.create_padding(300)

        
        return builder.build_packet()

    def generate_query_with_mis_count(self, **kwargs) -> bytes:
        """生成查询报文中ANCOUNT非零的数据包"""
        builder = DNSPacketBuilder()
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)
        builder.set_header_field("Opcode", 0, 17, 4)
        builder.set_header_field("AA", 0, 21, 1)
        builder.set_header_field("TC", 0, 22, 1)
        builder.set_header_field("RD", 1, 23, 1)
        builder.set_header_field("RA", 0, 24, 1)
        builder.set_header_field("Z", 0, 25, 3)
        builder.set_header_field("RCODE", 0, 28, 4)
        builder.set_header_field("QDCOUNT", 0, 32, 16)
        # 违规: 查询报文中ANCOUNT非零
        builder.set_header_field("ANCOUNT", 0, 48, 16)
        builder.set_header_field("NSCOUNT", 0, 64, 16)
        builder.set_header_field("ARCOUNT", 1, 80, 16)
        
        builder.question = builder.encode_domain_name("example.com")
        builder.question.extend(struct.pack("!HH", 1, 1))
        builder.additional = self.create_padding(300)

        #for i in range(3):

            # opt_record = bytearray()
            # opt_record.append(0)  # Root domain
            # opt_record.extend(struct.pack("!H", 41))  # OPT type
            # opt_record.extend(struct.pack("!H", 65535))  # UDP size
            # opt_record.extend(struct.pack("!L", 0))
            # #opt_record.extend(struct.pack("!L", 0))
            # opt_record = self._create_massive_opt_record(i)
            # builder.additional.extend(opt_record)

        # opt_record.extend(struct.pack("!L", 0))
        # builder.additional.extend(opt_record)




        
        return builder.build_packet()

    def generate_query_with_mis_count2(self, **kwargs) -> bytes:
        """测试通过违规count增大响应包"""
        builder = DNSPacketBuilder()
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)
        builder.set_header_field("Opcode", 0, 17, 4)
        builder.set_header_field("AA", 0, 21, 1)
        builder.set_header_field("TC", 0, 22, 1)
        builder.set_header_field("RD", 1, 23, 1)
        builder.set_header_field("RA", 0, 24, 1)
        builder.set_header_field("Z", 0, 25, 3)
        builder.set_header_field("RCODE", 0, 28, 4)
        builder.set_header_field("QDCOUNT",3, 32, 16)
        # 违规: 查询报文中ANCOUNT非零
        builder.set_header_field("ANCOUNT", 0, 48, 16)
        builder.set_header_field("NSCOUNT", 0, 64, 16)
        builder.set_header_field("ARCOUNT", 1, 80, 16)
        
        # builder.question = builder.encode_domain_name("example.com")
        # builder.question.extend(struct.pack("!HH", 1, 1))
        domains = ["example.com", "baidu.com", "google.com",
        #  "taobao.com", "sina.com",
         "suc.doeresearch.online"]

        # for i in range(1,4):
        #     oversized_domain = ''
        #     label = ''.join(random.choices(string.ascii_lowercase + string.digits, k=3))* 20
        #     total_length = 0
        #     while total_length < 50:  # 超过255字节限制
        #         oversized_domain += label+'.'
        #         total_length = len(oversized_domain)
        #     domains[i] = oversized_domain+domains[i]
        
        #domains.append('happy.suc.doeresearch.online')

        for i in range(1):
            builder.question.extend(builder.encode_domain_name(domains[i%4]))
            builder.question.extend(struct.pack("!HH", 1, 1))

        for i in range(1):
            builder.answer.extend(builder.encode_domain_name("baidu.com"))
            builder.answer.extend(struct.pack("!HH", 1, 1))
            builder.answer.extend(struct.pack("!I", 3600))    # TTL (例如 3600 秒)
            builder.answer.extend(struct.pack("!H", 4))       # 数据长度 (例如 IPv4 地址 4 字节)
            builder.answer.extend(struct.pack("!BBBB", 192, 168, 1, i))  # 示例 IPv4 地址

        # for i in range(5):
        #     builder.authority.extend(builder.encode_domain_name("baidu.com"))
        #     builder.authority.extend(struct.pack("!HH", 1, 1))
        #     builder.authority.extend(struct.pack("!I", 3600))    # TTL (例如 3600 秒)
        #     builder.authority.extend(struct.pack("!H", 4))       # 数据长度 (例如 IPv4 地址 4 字节)
        #     builder.authority.extend(struct.pack("!BBBB", 192, 168, 1, i))  # 示例 IPv4 地址

        opt_record = bytearray()
        opt_record.append(0)  # Root domain
        opt_record.extend(struct.pack("!H", 41))  # OPT type
        opt_record.extend(struct.pack("!H", 65535))  # UDP size
        opt_record.extend(struct.pack("!L", 0))
        opt_record.extend(struct.pack("!H", 0))

        # padding_size = random.randint(100, 150)
        # padding_data = bytearray()
        # padding_data.extend(struct.pack("!HH", 12, padding_size))  # Padding option
        # padding_data.extend(b"\x00" * padding_size)
        
        # opt_record.extend(struct.pack("!H", len(padding_data)))
        # opt_record.extend(padding_data)
        
        builder.additional = opt_record

        # for i in range(4):

        #     opt_record = bytearray()
        #     opt_record.append(0)  # Root domain
        #     opt_record.extend(struct.pack("!H", 41))  # OPT type
        #     opt_record.extend(struct.pack("!H", 65535))  # UDP size
        #     opt_record.extend(struct.pack("!L", 0))
        #     opt_record.extend(struct.pack("!H", 0))
        #     #opt_record = self._create_massive_opt_record(i)
        #     builder.additional.extend(opt_record)

        # opt_record.extend(struct.pack("!L", 0))
        # builder.additional.extend(opt_record)




        
        return builder.build_packet()
    
    def generate_huge_qdcount(self, **kwargs) -> bytes:
        """生成极大QDCOUNT值的数据包"""
        builder = DNSPacketBuilder()
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)
        builder.set_header_field("Opcode", 0, 17, 4)
        builder.set_header_field("AA", 0, 21, 1)
        builder.set_header_field("TC", 0, 22, 1)
        builder.set_header_field("RD", 1, 23, 1)
        builder.set_header_field("RA", 0, 24, 1)
        builder.set_header_field("Z", 0, 25, 3)
        builder.set_header_field("RCODE", 0, 28, 4)
        # 违规: 极大的QDCOUNT值
        huge_values = [32767, 65535, 65534, 10000, 1000]
        builder.set_header_field("QDCOUNT", 2, 32, 16)
        builder.set_header_field("ANCOUNT", 1, 48, 16)
        builder.set_header_field("NSCOUNT", 1, 64, 16)
        builder.set_header_field("ARCOUNT", 0, 80, 16)
        
        builder.additional = self.create_padding(5000)

        # 不添加Question部分，让解析器处理不匹配
        return builder.build_packet()
    
    def generate_invalid_label_length(self, **kwargs) -> bytes:
        """生成域名标签长度错误的数据包"""
        builder = DNSPacketBuilder()
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)
        builder.set_header_field("Opcode", 0, 17, 4)
        builder.set_header_field("AA", 0, 21, 1)
        builder.set_header_field("TC", 0, 22, 1)
        builder.set_header_field("RD", 1, 23, 1)
        builder.set_header_field("RA", 0, 24, 1)
        builder.set_header_field("Z", 0, 25, 3)
        builder.set_header_field("RCODE", 0, 28, 4)
        builder.set_header_field("QDCOUNT", 1, 32, 16)
        builder.set_header_field("ANCOUNT", 0, 48, 16)
        builder.set_header_field("NSCOUNT", 0, 64, 16)
        builder.set_header_field("ARCOUNT", 1, 80, 16)
        
        # 违规: 构造错误的域名标签长度
        malformed_domain = bytearray()
        malformed_domain.append(100)  # 声明标签长度为100
        malformed_domain.extend(b"a.com")  # 但实际只有5个字节
        malformed_domain.append(0)  # 结束符
        
        builder.question = malformed_domain
        builder.question.extend(struct.pack("!HH", 1, 1))

        opt_record = bytearray()
        opt_record.append(0)  # Root domain
        opt_record.extend(struct.pack("!H", 41))  # OPT type
        opt_record.extend(struct.pack("!H", 65535))  # UDP size
        opt_record.extend(struct.pack("!L", 0))

        padding_size = random.randint(1000, 1200)
        padding_data = bytearray()
        padding_data.extend(struct.pack("!HH", 12, padding_size))  # Padding option
        padding_data.extend(b"\x00" * padding_size)
        
        opt_record.extend(struct.pack("!H", len(padding_data)))
        opt_record.extend(padding_data)
        builder.additional = opt_record


        
        return builder.build_packet()
    
    def generate_overflow_pointer(self, **kwargs) -> bytes:
        """生成压缩指针越界的数据包"""
        builder = DNSPacketBuilder()
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)
        builder.set_header_field("Opcode", 0, 17, 4)
        builder.set_header_field("AA", 0, 21, 1)
        builder.set_header_field("TC", 0, 22, 1)
        builder.set_header_field("RD", 1, 23, 1)
        builder.set_header_field("RA", 0, 24, 1)
        builder.set_header_field("Z", 0, 25, 3)
        builder.set_header_field("RCODE", 0, 28, 4)
        builder.set_header_field("QDCOUNT", 1, 32, 16)
        builder.set_header_field("ANCOUNT", 0, 48, 16)
        builder.set_header_field("NSCOUNT", 0, 64, 16)
        builder.set_header_field("ARCOUNT", 0, 80, 16)
        
        # 违规: 压缩指针指向数据包外部
        malformed_domain = bytearray()
        # 压缩指针格式: 11xxxxxx xxxxxxxx (前两位为11)
        overflow_pointer = 0xC000 | random.randint(1000, 65535)  # 指向远超数据包长度的位置
        malformed_domain.extend(struct.pack("!H", overflow_pointer))
        
        builder.question = malformed_domain
        builder.question.extend(struct.pack("!HH", 1, 1))

        builder.additional = self.create_padding(300)
        
        return builder.build_packet()
    
    def generate_compression_loop(self, **kwargs) -> bytes:
        """生成压缩指针循环引用的数据包"""
        builder = DNSPacketBuilder()
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)
        builder.set_header_field("Opcode", 0, 17, 4)
        builder.set_header_field("AA", 0, 21, 1)
        builder.set_header_field("TC", 0, 22, 1)
        builder.set_header_field("RD", 1, 23, 1)
        builder.set_header_field("RA", 0, 24, 1)
        builder.set_header_field("Z", 0, 25, 3)
        builder.set_header_field("RCODE", 0, 28, 4)
        builder.set_header_field("QDCOUNT", 1, 32, 16)
        builder.set_header_field("ANCOUNT", 0, 48, 16)
        builder.set_header_field("NSCOUNT", 0, 64, 16)
        builder.set_header_field("ARCOUNT", 0, 80, 16)
        
        # 违规: 创建压缩指针循环
        # 在Question部分创建两个互相指向的压缩指针
        question_start = 12  # Header长度
        malformed_domain = bytearray()
        
        # 第一个指针指向第二个指针位置
        ptr1 = 0xC000 | (question_start + 2)
        malformed_domain.extend(struct.pack("!H", ptr1))
        
        # 第二个指针指向第一个指针位置  
        ptr2 = 0xC000 | question_start
        malformed_domain.extend(struct.pack("!H", ptr2))
        
        builder.question = malformed_domain
        builder.question.extend(struct.pack("!HH", 1, 1))

        builder.additional = self.create_padding(300)
        
        return builder.build_packet()
    
    def generate_oversized_domain(self, **kwargs) -> bytes:
        """生成域名长度超过255字节的数据包"""
        builder = DNSPacketBuilder()
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)
        builder.set_header_field("Opcode", 0, 17, 4)
        builder.set_header_field("AA", 0, 21, 1)
        builder.set_header_field("TC", 0, 22, 1)
        builder.set_header_field("RD", 1, 23, 1)
        builder.set_header_field("RA", 0, 24, 1)
        builder.set_header_field("Z", 0, 25, 3)
        builder.set_header_field("RCODE", 0, 28, 4)
        builder.set_header_field("QDCOUNT", 1, 32, 16)
        builder.set_header_field("ANCOUNT", 0, 48, 16)
        builder.set_header_field("NSCOUNT", 0, 64, 16)
        builder.set_header_field("ARCOUNT", 0, 80, 16)
        
        # 违规: 构造超过255字节的域名
        oversized_domain = bytearray()
        # 创建多个63字节的标签直到超过255字节
        label = "a" * 63
        total_length = 0
        
        while total_length < 280:  # 超过255字节限制
            oversized_domain.append(len(label))
            oversized_domain.extend(label.encode('ascii'))
            total_length += len(label) + 1
        
        oversized_domain.append(0)  # 结束符
        
        builder.question = oversized_domain
        builder.question.extend(struct.pack("!HH", 1, 1))

        builder.additional = self.create_padding(300)
        
        return builder.build_packet()
    
    def generate_invalid_opt_type(self, **kwargs) -> bytes:
        """生成OPT记录类型非41的数据包"""
        builder = DNSPacketBuilder()
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)
        builder.set_header_field("Opcode", 0, 17, 4)
        builder.set_header_field("AA", 0, 21, 1)
        builder.set_header_field("TC", 0, 22, 1)
        builder.set_header_field("RD", 1, 23, 1)
        builder.set_header_field("RA", 0, 24, 1)
        builder.set_header_field("Z", 0, 25, 3)
        builder.set_header_field("RCODE", 0, 28, 4)
        builder.set_header_field("QDCOUNT", 1, 32, 16)
        builder.set_header_field("ANCOUNT", 0, 48, 16)
        builder.set_header_field("NSCOUNT", 0, 64, 16)
        builder.set_header_field("ARCOUNT", 1, 80, 16)  # 包含OPT记录
        
        # 添加正常Question
        builder.question = builder.encode_domain_name("example.com")
        builder.question.extend(struct.pack("!HH", 1, 1))
        
        # 添加错误的OPT记录
        opt_record = bytearray()
        opt_record.append(0)  # Root domain name
        # 违规: 使用非41的类型
        invalid_types = [1, 2, 5, 15, 16, 28, 42, 43, 100]
        opt_record.extend(struct.pack("!H", random.choice(invalid_types)))  # 错误的TYPE
        opt_record.extend(struct.pack("!H", 4096))  # UDP size
        opt_record.extend(struct.pack("!L", 0))     # TTL (Extended RCODE + Version + Flags)
        opt_record.extend(struct.pack("!H", 0))     # RDLENGTH
        
        builder.additional = opt_record
        return builder.build_packet()
    
    def generate_invalid_edns_version(self, **kwargs) -> bytes:
        """生成EDNS版本非0的数据包"""
        builder = DNSPacketBuilder()
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)
        builder.set_header_field("Opcode", 0, 17, 4)
        builder.set_header_field("AA", 0, 21, 1)
        builder.set_header_field("TC", 0, 22, 1)
        builder.set_header_field("RD", 1, 23, 1)
        builder.set_header_field("RA", 0, 24, 1)
        builder.set_header_field("Z", 0, 25, 3)
        builder.set_header_field("RCODE", 0, 28, 4)
        builder.set_header_field("QDCOUNT", 1, 32, 16)
        builder.set_header_field("ANCOUNT", 0, 48, 16)
        builder.set_header_field("NSCOUNT", 0, 64, 16)
        builder.set_header_field("ARCOUNT", 1, 80, 16)
        
        builder.question = builder.encode_domain_name("example.com")
        builder.question.extend(struct.pack("!HH", 1, 1))
        
        # 构造带有无效版本的OPT记录
        opt_record = bytearray()
        opt_record.append(0)  # Root domain
        opt_record.extend(struct.pack("!H", 41))  # OPT type
        opt_record.extend(struct.pack("!H", 4096))  # UDP size
        
        # TTL字段包含: Extended RCODE (8位) + Version (8位) + Flags (16位)
        invalid_version = random.randint(1, 255)  # 非0版本
        ttl = (0 << 24) | (invalid_version << 16) | 0  # 违规版本
        opt_record.extend(struct.pack("!L", ttl))

        padding_size = random.randint(1000, 1500)
        padding_data = bytearray()
        padding_data.extend(struct.pack("!HH", 12, padding_size))  # Padding option
        padding_data.extend(b"\x00" * padding_size)
        
        opt_record.extend(struct.pack("!H", len(padding_data)))
        opt_record.extend(padding_data)
        
        builder.additional = opt_record
        return builder.build_packet()
    
    def generate_nonzero_opt_z(self, **kwargs) -> bytes:
        """生成OPT记录Z字段非零的数据包"""
        builder = DNSPacketBuilder()
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)
        builder.set_header_field("Opcode", 0, 17, 4)
        builder.set_header_field("AA", 0, 21, 1)
        builder.set_header_field("TC", 0, 22, 1)
        builder.set_header_field("RD", 1, 23, 1)
        builder.set_header_field("RA", 0, 24, 1)
        builder.set_header_field("Z", 0, 25, 3)
        builder.set_header_field("RCODE", 0, 28, 4)
        builder.set_header_field("QDCOUNT", 1, 32, 16)
        builder.set_header_field("ANCOUNT", 0, 48, 16)
        builder.set_header_field("NSCOUNT", 0, 64, 16)
        builder.set_header_field("ARCOUNT", 1, 80, 16)
        
        builder.question = builder.encode_domain_name("example.com")
        builder.question.extend(struct.pack("!HH", 1, 1))
        
        # 构造Z字段非零的OPT记录
        opt_record = bytearray()
        opt_record.append(0)  # Root domain
        opt_record.extend(struct.pack("!H", 41))  # OPT type
        opt_record.extend(struct.pack("!H", 4096))  # UDP size
        
        # TTL字段: Extended RCODE (8位) + Version (8位) + DO (1位) + Z (15位)
        # 违规: Z字段设置为非零值
        invalid_z = random.randint(1, 32767)  # 15位非零值
        ttl = (0 << 24) | (0 << 16) | invalid_z
        opt_record.extend(struct.pack("!L", ttl))
        opt_record.extend(struct.pack("!H", 0))  # RDLENGTH
        
        builder.additional = opt_record
        return builder.build_packet()
    
    def generate_small_udp_size(self, **kwargs) -> bytes:
        """生成UDP负载大小小于512的数据包"""
        builder = DNSPacketBuilder()
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)
        builder.set_header_field("Opcode", 0, 17, 4)
        builder.set_header_field("AA", 0, 21, 1)
        builder.set_header_field("TC", 0, 22, 1)
        builder.set_header_field("RD", 1, 23, 1)
        builder.set_header_field("RA", 0, 24, 1)
        builder.set_header_field("Z", 0, 25, 3)
        builder.set_header_field("RCODE", 0, 28, 4)
        builder.set_header_field("QDCOUNT", 1, 32, 16)
        builder.set_header_field("ANCOUNT", 0, 48, 16)
        builder.set_header_field("NSCOUNT", 0, 64, 16)
        builder.set_header_field("ARCOUNT", 1, 80, 16)
        
        builder.question = builder.encode_domain_name("example.com")
        builder.question.extend(struct.pack("!HH", 1, 1))
        
        # 构造UDP大小小于512的OPT记录
        opt_record = bytearray()
        opt_record.append(0)  # Root domain
        opt_record.extend(struct.pack("!H", 41))  # OPT type
        # 违规: UDP负载大小小于最小值512
        small_sizes = [0, 1, 100, 256, 511]
        opt_record.extend(struct.pack("!H", random.choice(small_sizes)))
        opt_record.extend(struct.pack("!L", 0))  # TTL
        opt_record.extend(struct.pack("!H", 0))  # RDLENGTH
        
        builder.additional = opt_record
        return builder.build_packet()
    
    def generate_false_truncation(self, **kwargs) -> bytes:
        """生成TC=1但报文未截断的数据包"""
        builder = DNSPacketBuilder()
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)
        builder.set_header_field("Opcode", 0, 17, 4)
        builder.set_header_field("AA", 0, 21, 1)
        # 违规: 设置TC标志但报文很小
        builder.set_header_field("TC", 1, 22, 1)
        builder.set_header_field("RD", 1, 23, 1)
        builder.set_header_field("RA", 0, 24, 1)
        builder.set_header_field("Z", 0, 25, 3)
        builder.set_header_field("RCODE", 0, 28, 4)
        builder.set_header_field("QDCOUNT", 1, 32, 16)
        builder.set_header_field("ANCOUNT", 0, 48, 16)
        builder.set_header_field("NSCOUNT", 0, 64, 16)
        builder.set_header_field("ARCOUNT", 0, 80, 16)
        
        # 添加很短的域名，使整个报文远小于512字节
        builder.question = builder.encode_domain_name("example.com")
        builder.question.extend(struct.pack("!HH", 1, 1))

        builder.additional = self.create_padding(300)
        
        return builder.build_packet()
    
    def generate_invalid_type_class(self, **kwargs) -> bytes:
        """生成无效QTYPE/QCLASS组合的数据包"""
        builder = DNSPacketBuilder()
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)
        builder.set_header_field("Opcode", 0, 17, 4)
        builder.set_header_field("AA", 0, 21, 1)
        builder.set_header_field("TC", 0, 22, 1)
        builder.set_header_field("RD", 1, 23, 1)
        builder.set_header_field("RA", 0, 24, 1)
        builder.set_header_field("Z", 0, 25, 3)
        builder.set_header_field("RCODE", 0, 28, 4)
        builder.set_header_field("QDCOUNT", 1, 32, 16)
        builder.set_header_field("ANCOUNT", 0, 48, 16)
        builder.set_header_field("NSCOUNT", 0, 64, 16)
        builder.set_header_field("ARCOUNT", 0, 80, 16)
        
        builder.question = builder.encode_domain_name("example.com")
        
        # 违规: 使用无效的QTYPE/QCLASS组合
        invalid_combinations = [
            (0, 1),      # QTYPE=0 (保留)
            (65535, 1),  # QTYPE=65535 (最大值)
            (1, 0),      # QCLASS=0 (保留)
            (1, 65535),  # QCLASS=65535 (最大值)
            (65534, 65534), # 两个都是极大值
        ]
        
        qtype, qclass = random.choice(invalid_combinations)
        builder.question.extend(struct.pack("!HH", qtype, qclass))

        builder.additional = self.create_padding(300)
        
        return builder.build_packet()
    
    def generate_zero_qdcount(self, **kwargs) -> bytes:
        """生成QDCOUNT为0的数据包"""
        builder = DNSPacketBuilder()
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)
        builder.set_header_field("Opcode", 0, 17, 4)
        builder.set_header_field("AA", 0, 21, 1)
        builder.set_header_field("TC", 0, 22, 1)
        builder.set_header_field("RD", 1, 23, 1)
        builder.set_header_field("RA", 0, 24, 1)
        builder.set_header_field("Z", 0, 25, 3)
        builder.set_header_field("RCODE", 0, 28, 4)
        # 违规: QDCOUNT为0但这是一个查询
        builder.set_header_field("QDCOUNT", 0, 32, 16)
        builder.set_header_field("ANCOUNT", 0, 48, 16)
        builder.set_header_field("NSCOUNT", 0, 64, 16)
        builder.set_header_field("ARCOUNT", 0, 80, 16)

        builder.additional = self.create_padding(300)
        
        # 不添加Question部分
        return builder.build_packet()
    
    def generate_multiple_questions(self, **kwargs) -> bytes:
        """生成多个问题的数据包"""
        builder = DNSPacketBuilder()
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)
        builder.set_header_field("Opcode", 0, 17, 4)
        builder.set_header_field("AA", 0, 21, 1)
        builder.set_header_field("TC", 0, 22, 1)
        builder.set_header_field("RD", 1, 23, 1)
        builder.set_header_field("RA", 0, 24, 1)
        builder.set_header_field("Z", 0, 25, 3)
        builder.set_header_field("RCODE", 0, 28, 4)
        # 违规: 标准查询中包含多个问题
        num_questions = random.randint(320, 350)
        builder.set_header_field("QDCOUNT", num_questions, 32, 16)
        builder.set_header_field("ANCOUNT", 0, 48, 16)
        builder.set_header_field("NSCOUNT", 0, 64, 16)
        builder.set_header_field("ARCOUNT", 1, 80, 16)
        
        # 添加多个问题
        # domains = ["example.com", "test.org", "sample.net", "demo.info", "trial.biz"]
        # for i in range(num_questions):
        #     domain = domains[i % len(domains)]
        #     builder.question.extend(builder.encode_domain_name(domain))
        #     builder.question.extend(struct.pack("!HH", 1, 1))  # A record, IN class
        #domains = ["a","b","c","d","e","f",'g','h','i','j','k','l','m','n','o','p','q','r','s','t','u','v','w','x','y','z']
        for i in range(num_questions):
            # 违规: 构造超过255字节的域名
            oversized_domain = bytearray()
            # 创建多个63字节的标签直到超过255字节
            label = ''.join(random.choices(string.ascii_lowercase + string.digits, k=3))* 20
            total_length = 0
            while total_length < 180:  # 超过255字节限制
                oversized_domain.append(len(label))
                oversized_domain.extend(label.encode('ascii'))
                total_length += len(label) + 1
            oversized_domain.append(0)  # 结束符
            builder.question.extend(oversized_domain)
            builder.question.extend(struct.pack("!HH", 1, 1))  # A record, IN class

        opt_record = bytearray()
        opt_record.append(0)  # Root domain
        opt_record.extend(struct.pack("!H", 41))  # OPT type
        opt_record.extend(struct.pack("!H", 65535))  # UDP size
        opt_record.extend(struct.pack("!L", 0))  # TTL
        opt_record.extend(struct.pack("!H", 0))  # RDLENGTH
        builder.additional = opt_record
        
        return builder.build_packet()

    def generate_multiple_real_questions(self, **kwargs) -> bytes:
        """生成多个问题的数据包"""
        builder = DNSPacketBuilder()
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)
        builder.set_header_field("Opcode", 0, 17, 4)
        builder.set_header_field("AA", 0, 21, 1)
        builder.set_header_field("TC", 0, 22, 1)
        builder.set_header_field("RD", 1, 23, 1)
        builder.set_header_field("RA", 0, 24, 1)
        builder.set_header_field("Z", 0, 25, 3)
        builder.set_header_field("RCODE", 0, 28, 4)
        # 违规: 标准查询中包含多个问题
        num_questions = random.randint(2, 4)
        builder.set_header_field("QDCOUNT", num_questions, 32, 16)
        builder.set_header_field("ANCOUNT", 0, 48, 16)
        builder.set_header_field("NSCOUNT", 0, 64, 16)
        builder.set_header_field("ARCOUNT", 1, 80, 16)
        
        # 添加多个问题
        domains = ["example.com", "baidu.com", "google.com", "microsoft.com", "apple.com"]
        for i in range(num_questions):
            domain = domains[i % len(domains)]
            builder.question.extend(builder.encode_domain_name(domain))
            builder.question.extend(struct.pack("!HH", 1, 1))  # A record, IN class
 

        opt_record = bytearray()
        opt_record.append(0)  # Root domain
        opt_record.extend(struct.pack("!H", 41))  # OPT type
        opt_record.extend(struct.pack("!H", 65535))  # UDP size
        opt_record.extend(struct.pack("!L", 0))  # TTL
        opt_record.extend(struct.pack("!H", 0))  # RDLENGTH
        builder.additional = opt_record
        
        return builder.build_packet()
    
    def generate_query_with_nscount(self, **kwargs) -> bytes:
        """生成查询报文中NSCOUNT非零的数据包"""
        builder = DNSPacketBuilder()
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)
        builder.set_header_field("Opcode", 0, 17, 4)
        builder.set_header_field("AA", 0, 21, 1)
        builder.set_header_field("TC", 0, 22, 1)
        builder.set_header_field("RD", 1, 23, 1)
        builder.set_header_field("RA", 0, 24, 1)
        builder.set_header_field("Z", 0, 25, 3)
        builder.set_header_field("RCODE", 0, 28, 4)
        builder.set_header_field("QDCOUNT", 1, 32, 16)
        builder.set_header_field("ANCOUNT", 0, 48, 16)
        # 违规: 查询报文中NSCOUNT非零
        builder.set_header_field("NSCOUNT", random.randint(2, 20), 64, 16)
        builder.set_header_field("ARCOUNT", 0, 80, 16)
        
        builder.question = builder.encode_domain_name("example.com")
        builder.question.extend(struct.pack("!HH", 1, 1))

        builder.additional = self.create_padding(300)
        
        return builder.build_packet()
    
    def generate_binary_label(self, **kwargs) -> bytes:
        """生成包含二进制数据的标签"""
        builder = DNSPacketBuilder()
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)
        builder.set_header_field("Opcode", 0, 17, 4)
        builder.set_header_field("AA", 0, 21, 1)
        builder.set_header_field("TC", 0, 22, 1)
        builder.set_header_field("RD", 1, 23, 1)
        builder.set_header_field("RA", 0, 24, 1)
        builder.set_header_field("Z", 0, 25, 3)
        builder.set_header_field("RCODE", 0, 28, 4)
        builder.set_header_field("QDCOUNT", 1, 32, 16)
        builder.set_header_field("ANCOUNT", 0, 48, 16)
        builder.set_header_field("NSCOUNT", 0, 64, 16)
        builder.set_header_field("ARCOUNT", 0, 80, 16)
        
        # 违规: 构造包含二进制数据的域名标签
        binary_domain = bytearray()
        # 第一个标签包含二进制数据和特殊字符
        binary_label = bytearray([0x00, 0x01, 0x02, 0x03, 0xFF, 0xFE, ord('.'), ord('@'), ord(' ')])
        binary_domain.append(len(binary_label))
        binary_domain.extend(binary_label)
        
        # 添加正常的标签
        binary_domain.append(3)
        binary_domain.extend(b"com")
        binary_domain.append(0)  # 结束符
        
        builder.question = binary_domain
        builder.question.extend(struct.pack("!HH", 1, 1))

        builder.additional = self.create_padding(300)

       


        
        return builder.build_packet()
    
    def generate_local_domain_abuse(self, **kwargs) -> bytes:
        """生成滥用.local域名的数据包"""
        builder = DNSPacketBuilder()
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)
        builder.set_header_field("Opcode", 0, 17, 4)
        builder.set_header_field("AA", 0, 21, 1)
        builder.set_header_field("TC", 0, 22, 1)
        builder.set_header_field("RD", 1, 23, 1)
        builder.set_header_field("RA", 0, 24, 1)
        builder.set_header_field("Z", 0, 25, 3)
        builder.set_header_field("RCODE", 0, 28, 4)
        builder.set_header_field("QDCOUNT", 1, 32, 16)
        builder.set_header_field("ANCOUNT", 0, 48, 16)
        builder.set_header_field("NSCOUNT", 0, 64, 16)
        builder.set_header_field("ARCOUNT", 0, 80, 16)
        
        # 违规: 使用特殊域名如.local或.invalid
        special_domains = [
            "malicious.local",
            "test.invalid", 
            "example.localhost",
            "fake.local"
        ]
        domain = random.choice(special_domains)
        
        builder.question = builder.encode_domain_name(domain)
        builder.question.extend(struct.pack("!HH", 1, 1))

        builder.additional = self.create_padding(300)
        
        return builder.build_packet()
    
    def generate_wildcard_abuse(self, **kwargs) -> bytes:
        """生成滥用通配符域名的数据包"""
        builder = DNSPacketBuilder()
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)
        builder.set_header_field("Opcode", 0, 17, 4)
        builder.set_header_field("AA", 0, 21, 1)
        builder.set_header_field("TC", 0, 22, 1)
        builder.set_header_field("RD", 1, 23, 1)
        builder.set_header_field("RA", 0, 24, 1)
        builder.set_header_field("Z", 0, 25, 3)
        builder.set_header_field("RCODE", 0, 28, 4)
        builder.set_header_field("QDCOUNT", 1, 32, 16)
        builder.set_header_field("ANCOUNT", 0, 48, 16)
        builder.set_header_field("NSCOUNT", 0, 64, 16)
        builder.set_header_field("ARCOUNT", 0, 80, 16)
        
        # 违规: 不当使用通配符域名
        wildcard_domains = [
            "*.example.com",
            "*.*.test.org",  # 多重通配符
            "*malicious.com",  # 通配符后直接跟文本
            "sub.*.example.net"  # 通配符在中间
        ]
        domain = random.choice(wildcard_domains)
        
        builder.question = builder.encode_domain_name(domain)
        builder.question.extend(struct.pack("!HH", 1, 1))

        builder.additional = self.create_padding(300)
        
        return builder.build_packet()
    
    def generate_oversized_label(self, **kwargs) -> bytes:
        """生成单个标签超过63字节的数据包"""
        builder = DNSPacketBuilder()
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)
        builder.set_header_field("Opcode", 0, 17, 4)
        builder.set_header_field("AA", 0, 21, 1)
        builder.set_header_field("TC", 0, 22, 1)
        builder.set_header_field("RD", 1, 23, 1)
        builder.set_header_field("RA", 0, 24, 1)
        builder.set_header_field("Z", 0, 25, 3)
        builder.set_header_field("RCODE", 0, 28, 4)
        builder.set_header_field("QDCOUNT", 1, 32, 16)
        builder.set_header_field("ANCOUNT", 0, 48, 16)
        builder.set_header_field("NSCOUNT", 0, 64, 16)
        builder.set_header_field("ARCOUNT", 0, 80, 16)
        
        # 违规: 创建超过63字节的单个标签
        oversized_domain = bytearray()
        # 创建一个64-100字节的标签
        label_size = random.randint(64, 100)
        oversized_label = "a" * label_size
        oversized_domain.append(label_size)
        oversized_domain.extend(oversized_label.encode('ascii'))
        
        # 添加正常的.com标签
        oversized_domain.append(3)
        oversized_domain.extend(b"com")
        oversized_domain.append(0)  # 结束符
        
        builder.question = oversized_domain
        builder.question.extend(struct.pack("!HH", 1, 1))

        builder.additional = self.create_padding(300)
        
        return builder.build_packet()
    
    def generate_axfr_query(self, **kwargs) -> bytes:
        """生成AXFR区域传输查询"""
        builder = DNSPacketBuilder()
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)
        builder.set_header_field("Opcode", 0, 17, 4)
        builder.set_header_field("AA", 0, 21, 1)
        builder.set_header_field("TC", 0, 22, 1)
        builder.set_header_field("RD", 0, 23, 1)  # 区域传输通常不设置RD
        builder.set_header_field("RA", 0, 24, 1)
        builder.set_header_field("Z", 0, 25, 3)
        builder.set_header_field("RCODE", 0, 28, 4)
        builder.set_header_field("QDCOUNT", 1, 32, 16)
        builder.set_header_field("ANCOUNT", 0, 48, 16)
        builder.set_header_field("NSCOUNT", 0, 64, 16)
        builder.set_header_field("ARCOUNT", 0, 80, 16)
        
        # 违规: AXFR查询应该使用TCP而不是UDP
        builder.question = builder.encode_domain_name("example.com")
        builder.question.extend(struct.pack("!HH", 252, 1))  # AXFR=252, IN class

        builder.additional = self.create_padding(300)
        
        return builder.build_packet()
    
    def generate_qtype_any(self, **kwargs) -> bytes:
        """生成QTYPE=ANY的查询"""
        builder = DNSPacketBuilder()
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)
        builder.set_header_field("Opcode", 0, 17, 4)
        builder.set_header_field("AA", 0, 21, 1)
        builder.set_header_field("TC", 0, 22, 1)
        builder.set_header_field("RD", 1, 23, 1)
        builder.set_header_field("RA", 0, 24, 1)
        builder.set_header_field("Z", 0, 25, 3)
        builder.set_header_field("RCODE", 0, 28, 4)
        builder.set_header_field("QDCOUNT", 1, 32, 16)
        builder.set_header_field("ANCOUNT", 0, 48, 16)
        builder.set_header_field("NSCOUNT", 0, 64, 16)
        builder.set_header_field("ARCOUNT", 0, 80, 16)
        
        # 可能被滥用的QTYPE=ANY查询
        builder.question = builder.encode_domain_name("example.com")
        builder.question.extend(struct.pack("!HH", 255, 1))  # ANY=255, IN class

        builder.additional = self.create_padding(300)
        
        return builder.build_packet()
    
    def generate_unknown_qtype(self, **kwargs) -> bytes:
        """生成未知QTYPE的查询"""
        builder = DNSPacketBuilder()
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)
        builder.set_header_field("Opcode", 0, 17, 4)
        builder.set_header_field("AA", 0, 21, 1)
        builder.set_header_field("TC", 0, 22, 1)
        builder.set_header_field("RD", 1, 23, 1)
        builder.set_header_field("RA", 0, 24, 1)
        builder.set_header_field("Z", 0, 25, 3)
        builder.set_header_field("RCODE", 0, 28, 4)
        builder.set_header_field("QDCOUNT", 1, 32, 16)
        builder.set_header_field("ANCOUNT", 0, 48, 16)
        builder.set_header_field("NSCOUNT", 0, 64, 16)
        builder.set_header_field("ARCOUNT", 0, 80, 16)
        
        # 使用未定义的QTYPE值
        unknown_qtypes = [100, 200, 300, 1000, 2000, 30000, 50000]
        qtype = random.choice(unknown_qtypes)
        
        builder.question = builder.encode_domain_name("example.com")
        builder.question.extend(struct.pack("!HH", qtype, 1))

        builder.additional = self.create_padding(300)
        
        return builder.build_packet()
    
    def generate_malformed_cookie(self, **kwargs) -> bytes:
        """生成畸形COOKIE选项的数据包"""
        builder = DNSPacketBuilder()
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)
        builder.set_header_field("Opcode", 0, 17, 4)
        builder.set_header_field("AA", 0, 21, 1)
        builder.set_header_field("TC", 0, 22, 1)
        builder.set_header_field("RD", 1, 23, 1)
        builder.set_header_field("RA", 0, 24, 1)
        builder.set_header_field("Z", 0, 25, 3)
        builder.set_header_field("RCODE", 0, 28, 4)
        builder.set_header_field("QDCOUNT", 1, 32, 16)
        builder.set_header_field("ANCOUNT", 0, 48, 16)
        builder.set_header_field("NSCOUNT", 0, 64, 16)
        builder.set_header_field("ARCOUNT", 1, 80, 16)
        
        builder.question = builder.encode_domain_name("example.com")
        builder.question.extend(struct.pack("!HH", 1, 1))
        
        # 构造带有畸形COOKIE选项的OPT记录
        opt_record = bytearray()
        opt_record.append(0)  # Root domain
        opt_record.extend(struct.pack("!H", 41))  # OPT type
        opt_record.extend(struct.pack("!H", 4096))  # UDP size
        opt_record.extend(struct.pack("!L", 0))  # TTL
        
        # 违规: 畸形的COOKIE选项
        cookie_data = bytearray()
        cookie_data.extend(struct.pack("!H", 10))  # COOKIE option code
        # 无效的COOKIE长度(应该是8-40字节)
        invalid_lengths = [0, 1, 2, 7, 41, 50, 100]
        cookie_length = random.choice(invalid_lengths)
        cookie_data.extend(struct.pack("!H", cookie_length))
        cookie_data.extend(b"X" * cookie_length)  # 填充数据
        
        opt_record.extend(struct.pack("!H", len(cookie_data)))  # RDLENGTH
        opt_record.extend(cookie_data)
        
        builder.additional = opt_record
        return builder.build_packet()
    
    def generate_oversized_udp_packet(self, **kwargs) -> bytes:
        """生成超大UDP数据包"""
        builder = DNSPacketBuilder()
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)
        builder.set_header_field("Opcode", 0, 17, 4)
        builder.set_header_field("AA", 0, 21, 1)
        builder.set_header_field("TC", 0, 22, 1)
        builder.set_header_field("RD", 1, 23, 1)
        builder.set_header_field("RA", 0, 24, 1)
        builder.set_header_field("Z", 0, 25, 3)
        builder.set_header_field("RCODE", 0, 28, 4)
        builder.set_header_field("QDCOUNT", 1, 32, 16)
        builder.set_header_field("ANCOUNT", 0, 48, 16)
        builder.set_header_field("NSCOUNT", 0, 64, 16)
        builder.set_header_field("ARCOUNT", 5, 80, 16)
        
        builder.question = builder.encode_domain_name("example.com")
        builder.question.extend(struct.pack("!HH", 1, 1))
        
        # 构造超大的OPT记录以使整个数据包超大
        opt_record = bytearray()
        opt_record.append(0)  # Root domain
        opt_record.extend(struct.pack("!H", 41))  # OPT type
        opt_record.extend(struct.pack("!H", 65535))  # 最大UDP size
        opt_record.extend(struct.pack("!L", 0))  # TTL
        
        # 添加大量填充数据使数据包超过常规MTU
        padding_size = random.randint(65000, 65500)  # 2-6KB填充
        padding_data = bytearray()
        padding_data.extend(struct.pack("!H", 12))  # Padding option code
        padding_data.extend(struct.pack("!H", padding_size))
        padding_data.extend(b"\xFF" * padding_size)
        
        opt_record.extend(struct.pack("!H", len(padding_data)))  # RDLENGTH
        opt_record.extend(padding_data)
        
        builder.additional = opt_record
        return builder.build_packet()
    
    def generate_fragmented_query(self, target_ip: str = "8.8.8.8", **kwargs) -> List[bytes]:
        """生成真正的IP分片DNS查询"""
        # 首先生成一个大的DNS查询
        builder = DNSPacketBuilder()
        
        # 基础Header设置
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)
        builder.set_header_field("Opcode", 0, 17, 4)
        builder.set_header_field("AA", 0, 21, 1)
        builder.set_header_field("TC", 0, 22, 1)
        builder.set_header_field("RD", 1, 23, 1)
        builder.set_header_field("RA", 0, 24, 1)
        builder.set_header_field("Z", 0, 25, 3)
        builder.set_header_field("RCODE", 0, 28, 4)
        builder.set_header_field("QDCOUNT", 1, 32, 16)
        builder.set_header_field("ANCOUNT", 0, 48, 16)
        builder.set_header_field("NSCOUNT", 0, 64, 16)
        builder.set_header_field("ARCOUNT", 5, 80, 16)  # Additional记录
        
        # 构造大域名
        max_labels = []
        for i in range(4):  # 4个最大标签
            label = "x" * 63  # 最大标签长度
            max_labels.append(label)
        
        huge_domain = ".".join(max_labels) + ".frag.example.com"
        builder.question = builder.encode_domain_name(huge_domain)
        builder.question.extend(struct.pack("!HH", 16, 1))  # TXT查询

        # # 构造超大的OPT记录以使整个数据包超大
        # opt_record = bytearray()
        # opt_record.append(0)  # Root domain
        # opt_record.extend(struct.pack("!H", 41))  # OPT type
        # opt_record.extend(struct.pack("!H", 65535))  # 最大UDP size
        # opt_record.extend(struct.pack("!L", 0))  # TTL
        
        # # 添加大量填充数据使数据包超过常规MTU
        # padding_size = random.randint(8000,9000)  # 2-6KB填充
        # padding_data = bytearray()
        # padding_data.extend(struct.pack("!H", 12))  # Padding option code
        # padding_data.extend(struct.pack("!H", padding_size))
        # padding_data.extend(b"\xFF" * padding_size)
        
        # opt_record.extend(struct.pack("!H", len(padding_data)))  # RDLENGTH
        # opt_record.extend(padding_data)
        
        # builder.additional = opt_record


        # 添加EDNS0记录来增大数据包
        for i in range(20):  # 减少数量避免溢出
            opt_record = self._create_massive_opt_record(i)
            builder.additional.extend(opt_record)
        
        packet = builder.build_packet()
        print(f"生成超大DNS数据包: {len(packet)} 字节 (可能触发IP分片)")
        large_dns_packet = builder.build_packet()
        

        print(f"生成超大DNS数据包: {len(large_dns_packet)} 字节")
        
        # 使用IP分片攻击模块生成真正的分片
        try:
            from ip_fragmentation_attacks import IPv4FragmentationAttacks, FragmentationConfig
            
            # 创建分片攻击实例
            frag_attacks = IPv4FragmentationAttacks(target_ip, 55003)
            
            # 配置分片参数
            config = FragmentationConfig(
                fragment_size=200,  # 较小的分片大小确保分片
                overlap_size=0,     # 正常分片，无重叠
                max_fragments=100,
                delay_between_frags=0.001,
                randomize_order=False,
                duplicate_fragments=False,
                malformed_offset=False
            )
            
            # 生成分片
            fragments = frag_attacks.normal_fragmentation_attack(large_dns_packet, config)
            
            if fragments:
                print(f"成功生成 {len(fragments)} 个IP分片")
                return fragments
            else:
                print("分片生成失败，返回原始大包")
                return [large_dns_packet]
                
        except ImportError:
            print("警告: 无法导入IP分片攻击模块，返回原始大包")
            return [large_dns_packet]
        except Exception as e:
            print(f"分片生成出错: {e}")
            return [large_dns_packet]
    
    def _create_massive_opt_record(self, index: int) -> bytearray:
        """创建超大EDNS0记录"""
        opt_record = bytearray()
        opt_record.append(0)  # Root domain name
        opt_record.extend(struct.pack("!H", 41))  # OPT type
        opt_record.extend(struct.pack("!H", 65535))  # 最大UDP大小
        opt_record.extend(struct.pack("!L", 0))     # TTL
        
        # 构造大量EDNS选项数据
        rdata = bytearray()
        # for j in range(1):  # 20个选项
        #     option_code = 65000 + (index * 20) + j  # 实验性选项代码
        #     option_data = f"PADDING_DATA_{index}_{j}_" + "X" * 100
        #     option_data = option_data.encode('ascii')
            
        #     rdata.extend(struct.pack("!HH", option_code, len(option_data)))
        #     rdata.extend(option_data)
        
        opt_record.extend(struct.pack("!H", len(rdata)))
        opt_record.extend(rdata)
        
        return opt_record
    
    def generate_timing_attack(self, **kwargs) -> bytes:
        """生成计算密集型查询以进行时序攻击"""
        builder = DNSPacketBuilder()
        
        # 标准Header
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)
        builder.set_header_field("Opcode", 0, 17, 4)
        builder.set_header_field("RD", 1, 23, 1)
        builder.set_header_field("QDCOUNT", 1, 32, 16)
        builder.set_header_field("ARCOUNT", 1, 80, 16)
        
        # 构造可能导致复杂计算的域名
        # 使用大量数字和特殊字符，可能触发复杂的解析逻辑
        complex_domain = ""
        for i in range(10):
            # 混合数字、字母和连字符
            segment = ""
            for j in range(63):
                if j % 3 == 0:
                    segment += str(random.randint(0, 9))
                elif j % 3 == 1:
                    segment += chr(ord('a') + (j % 26))
                else:
                    segment += "-" if j > 0 and j < 62 else "a"  # 避免开头结尾的连字符
            
            complex_domain += segment + "."
        
        complex_domain += "timing-attack.example.com"
        
        builder.question = builder.encode_domain_name(complex_domain)
        builder.question.extend(struct.pack("!HH", 255, 1))  # ANY查询，可能触发更多处理
        
        # 添加复杂的EDNS选项
        opt_record = bytearray()
        opt_record.append(0)  # Root domain
        opt_record.extend(struct.pack("!H", 41))  # OPT type
        opt_record.extend(struct.pack("!H", 4096))  # UDP size
        opt_record.extend(struct.pack("!L", 0))    # TTL
        
        # 添加可能导致复杂处理的选项
        rdata = bytearray()
        # NSID选项 - 可能触发额外查找
        rdata.extend(struct.pack("!HH", 3, 0))  # NSID option, no data
        
        # 客户端子网选项 - 复杂的地址处理
        subnet_data = struct.pack("!HBB", 1, 24, 0) + bytes([192, 168, 1])  # IPv4 /24
        rdata.extend(struct.pack("!HH", 8, len(subnet_data)))
        rdata.extend(subnet_data)
        
        opt_record.extend(struct.pack("!H", len(rdata)))
        opt_record.extend(rdata)
        
        builder.additional = opt_record
        
        return builder.build_packet()
    
    def generate_resource_exhaustion(self, **kwargs) -> bytes:
        """生成资源耗尽攻击数据包"""
        builder = DNSPacketBuilder()
        
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)
        builder.set_header_field("Opcode", 0, 17, 4)
        builder.set_header_field("RD", 1, 23, 1)
        # 声明大量查询，但实际只发送一个
        builder.set_header_field("QDCOUNT", 65535, 32, 16)  # 最大值
        
        # 构造可能导致大量递归查询的域名
        # 使用深层嵌套的子域名
        deep_domain = ""
        for i in range(20):  # 20层深度
            deep_domain += f"level{i}."
        
        deep_domain += "resource-exhaustion.example.com"
        
        builder.question = builder.encode_domain_name(deep_domain)
        builder.question.extend(struct.pack("!HH", 1, 1))

         # 构造超大的OPT记录以使整个数据包超大
        opt_record = bytearray()
        opt_record.append(0)  # Root domain
        opt_record.extend(struct.pack("!H", 41))  # OPT type
        opt_record.extend(struct.pack("!H", 65535))  # 最大UDP size
        opt_record.extend(struct.pack("!L", 0))  # TTL
        
        # 添加大量填充数据使数据包超过常规MTU
        padding_size = random.randint(600,610)  # 2-6KB填充
        padding_data = bytearray()
        padding_data.extend(struct.pack("!H", 12))  # Padding option code
        padding_data.extend(struct.pack("!H", padding_size))
        padding_data.extend(b"\xFF" * padding_size)
        
        opt_record.extend(struct.pack("!H", len(padding_data)))  # RDLENGTH
        opt_record.extend(padding_data)
        
        builder.additional = opt_record
        
        return builder.build_packet()
    
    # ===== 组合式畸形数据包生成器 =====
    
    def generate_combo_header_violations(self, **kwargs) -> bytes:
        """生成组合头部违规的数据包：策略[无效Opcode, 查询中设置AA, 查询中设置RA, Z非零, 查询中非零RCODE, QDCOUNT为0, 查询中非零ANCOUNT, 查询中非零NSCOUNT]"""
        builder = DNSPacketBuilder()
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)
        builder.set_header_field("Opcode", random.choice([3, 4, 5, 15]), 17, 4)  # 无效Opcode
        # 组合违规: 查询中同时设置AA和RA
        builder.set_header_field("AA", 1, 21, 1)
        builder.set_header_field("TC", 1, 22, 1)  # 设置TC但数据包很小
        builder.set_header_field("RD", 1, 23, 1)
        builder.set_header_field("RA", 1, 24, 1)  # 查询中设置RA
        builder.set_header_field("Z", random.randint(1, 7), 25, 3)  # Z非零
        builder.set_header_field("RCODE", random.randint(1, 5), 28, 4)  # 查询中非零RCODE
        builder.set_header_field("QDCOUNT", 0, 32, 16)  # QDCOUNT为0
        builder.set_header_field("ANCOUNT", random.randint(1, 5), 48, 16)  # 查询中非零ANCOUNT
        builder.set_header_field("NSCOUNT", random.randint(1, 3), 64, 16)  # 查询中非零NSCOUNT
        builder.set_header_field("ARCOUNT", 0, 80, 16)
        
        return builder.build_packet()
    
    def generate_combo_domain_violations(self, **kwargs) -> bytes:
        """生成组合域名违规的数据包：策略[单个标签超过63字节, 包含二进制数据的标签, 域名标签长度错误, 压缩指针越界, 无效QTYPE/QCLASS]"""
        builder = DNSPacketBuilder()
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)
        builder.set_header_field("Opcode", 0, 17, 4)
        builder.set_header_field("AA", 0, 21, 1)
        builder.set_header_field("TC", 0, 22, 1)
        builder.set_header_field("RD", 1, 23, 1)
        builder.set_header_field("RA", 0, 24, 1)
        builder.set_header_field("Z", 0, 25, 3)
        builder.set_header_field("RCODE", 0, 28, 4)
        builder.set_header_field("QDCOUNT", 1, 32, 16)
        builder.set_header_field("ANCOUNT", 0, 48, 16)
        builder.set_header_field("NSCOUNT", 0, 64, 16)
        builder.set_header_field("ARCOUNT", 0, 80, 16)
        
        # 组合违规: 超长域名 + 超长标签 + 压缩指针问题
        malformed_domain = bytearray()
        
        # 第一个标签: 超过63字节
        oversized_label = "x" * 80
        malformed_domain.append(80)
        malformed_domain.extend(oversized_label.encode('ascii'))
        
        # 第二个标签: 包含二进制数据
        binary_label = bytearray([0xFF, 0xFE, 0x00, ord('.'), ord('*')])
        malformed_domain.append(len(binary_label))
        malformed_domain.extend(binary_label)
        
        # 第三个标签: 错误的标签长度声明
        malformed_domain.append(50)  # 声明50字节
        malformed_domain.extend(b"short")  # 但实际只有5字节
        
        # 添加一个超界压缩指针
        overflow_ptr = 0xC000 | random.randint(1000, 65535)
        malformed_domain.extend(struct.pack("!H", overflow_ptr))
        
        builder.question = malformed_domain
        builder.question.extend(struct.pack("!HH", 65535, 65535))  # 无效QTYPE/QCLASS
        
        return builder.build_packet()
    
    def generate_combo_edns_violations(self, **kwargs) -> bytes:
        """生成组合EDNS违规的数据包：策略[UDP负载大小小于512, EDNS版本非0, OPT记录Z字段非零, 畸形COOKIE选项, 未知选项, 超大填充选项]"""
        builder = DNSPacketBuilder()
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)
        builder.set_header_field("Opcode", 0, 17, 4)
        builder.set_header_field("AA", 0, 21, 1)
        builder.set_header_field("TC", 0, 22, 1)
        builder.set_header_field("RD", 1, 23, 1)
        builder.set_header_field("RA", 0, 24, 1)
        builder.set_header_field("Z", 0, 25, 3)
        builder.set_header_field("RCODE", 0, 28, 4)
        builder.set_header_field("QDCOUNT", 1, 32, 16)
        builder.set_header_field("ANCOUNT", 0, 48, 16)
        builder.set_header_field("NSCOUNT", 0, 64, 16)
        builder.set_header_field("ARCOUNT", 1, 80, 16)
        
        builder.question = builder.encode_domain_name("example.com")
        builder.question.extend(struct.pack("!HH", 1, 1))
        
        # 组合违规: 多个EDNS问题
        opt_record = bytearray()
        opt_record.append(0)  # Root domain
        opt_record.extend(struct.pack("!H", 41))
        opt_record.extend(struct.pack("!H", 65535))  # UDP size < 512
        
        # TTL字段: 错误的版本 + Z非零
        invalid_version = random.randint(1, 255)
        invalid_z = random.randint(1, 32767)
        ttl = (0 << 24) | (invalid_version << 16) | invalid_z
        opt_record.extend(struct.pack("!L", ttl))
        
        # 添加多个畸形选项
        options_data = bytearray()
        
        # 畸形COOKIE选项
        options_data.extend(struct.pack("!HH", 10, 1))  # COOKIE with invalid length
        options_data.extend(b"X")
        
        # 未知选项
        options_data.extend(struct.pack("!HH", 65535, 10))
        options_data.extend(b"\xFF" * 10)
        
        # 超大填充选项
        padding_size = random.randint(1000, 2000)
        options_data.extend(struct.pack("!HH", 12, padding_size))
        options_data.extend(b"\x00" * padding_size)
        
        opt_record.extend(struct.pack("!H", len(options_data)))
        opt_record.extend(options_data)
        
        builder.additional = opt_record
        return builder.build_packet()
    
    def generate_combo_extreme_violations(self, **kwargs) -> bytes:
        """生成极端组合违规的数据包：策略[最大Opcode, 查询中设置AA, 查询中设置RA, 最大Z值, 最大RCODE, 极大QDCOUNT, 极大ANCOUNT, 极大NSCOUNT, 极大ARCOUNT, 域名标签长度错误, 多个压缩指针越界, 无效QTYPE/QCLASS]"""
        builder = DNSPacketBuilder()
        # 极端的头部违规
        builder.set_header_field("ID", 65535, 0, 16)  # 最大ID
        builder.set_header_field("QR", 0, 16, 1)
        builder.set_header_field("Opcode", 15, 17, 4)  # 最大Opcode
        builder.set_header_field("AA", 1, 21, 1)
        builder.set_header_field("TC", 1, 22, 1)
        builder.set_header_field("RD", 1, 23, 1)
        builder.set_header_field("RA", 1, 24, 1)
        builder.set_header_field("Z", 7, 25, 3)  # 最大Z值
        builder.set_header_field("RCODE", 15, 28, 4)  # 最大RCODE
        builder.set_header_field("QDCOUNT", 65535, 32, 16)  # 最大QDCOUNT
        builder.set_header_field("ANCOUNT", 65535, 48, 16)  # 最大ANCOUNT
        builder.set_header_field("NSCOUNT", 65535, 64, 16)  # 最大NSCOUNT
        builder.set_header_field("ARCOUNT", 65535, 80, 16)  # 最大ARCOUNT
        
        # 极端的域名违规
        extreme_domain = bytearray()
        
        # 最大长度的标签（超过63字节限制）
        extreme_domain.append(255)  # 声明255字节
        extreme_domain.extend(b"A" * 100)  # 但只有100字节
        
        # 多个恶意压缩指针
        for i in range(5):
            ptr = 0xC000 | (65535 - i)  # 指向数据包外部
            extreme_domain.extend(struct.pack("!H", ptr))
        
        # 添加一些二进制垃圾数据
        extreme_domain.extend(b"\xFF\xFE\xFD\xFC\x00\x01\x02\x03")
        
        builder.question = extreme_domain
        builder.question.extend(struct.pack("!HH", 65535, 65535))
        
        return builder.build_packet()


class DNSSeedGenerator:
    """DNS种子语料生成器主类"""
    
    def __init__(self):
        self.psm = DNSProtocolSpecModel()
        self.generator = MalformedGenerator(self.psm)
        self.seed_corpus = []
        
        # 组合式生成器映射
        self.combo_generators = {
            "combo_header_violations": self.generator.generate_combo_header_violations,
            "combo_domain_violations": self.generator.generate_combo_domain_violations,
            "combo_edns_violations": self.generator.generate_combo_edns_violations,
            "combo_extreme_violations": self.generator.generate_combo_extreme_violations,
        }
        
        # 跨策略组合生成器
        self.cross_strategy_generators = {
            "buffer_overflow_attack": self._generate_buffer_overflow_attack,
            "memory_corruption_attack": self._generate_memory_corruption_attack,
            "parser_confusion_attack": self._generate_parser_confusion_attack,
            "resource_exhaustion_attack": self._generate_resource_exhaustion_attack,
            "compression_bomb_attack": self._generate_compression_bomb_attack,
            "multi_vector_attack": self._generate_multi_vector_attack,
            "state_machine_attack": self._generate_state_machine_attack,
            "amplification_attack": self._generate_amplification_attack,
            # "ip_fragmentation_attack": self.generator.generate_fragmented_query,
            "timing_attack": self.generator.generate_timing_attack,
            "advanced_resource_exhaustion": self.generator.generate_resource_exhaustion,
        }
    
    def generate_seeds_by_violation_type(self, violation_type: ViolationType, count: int = 10) -> List[Tuple[bytes, str]]:
        """按违规类型生成种子数据包"""
        violations = self.psm.get_violations_by_type(violation_type)
        seeds = []
        
        for violation in violations:
            generator_func = getattr(self.generator, violation.generator_func, None)
            if generator_func:
                for _ in range(count):
                    try:
                        packet = generator_func()
                        seeds.append((packet, violation.description))
                    except Exception as e:
                        print(f"生成 {violation.description} 时出错: {e}")
        
        return seeds
    
    def generate_high_severity_seeds(self, count_per_violation: int = 5) -> List[Tuple[bytes, str]]:
        """生成高严重性违规的种子数据包"""
        high_severity_violations = self.psm.get_high_severity_violations()
        seeds = []
        
        for violation in high_severity_violations:
            generator_func = getattr(self.generator, violation.generator_func, None)
            if generator_func:
                for _ in range(count_per_violation):
                    try:
                        packet = generator_func()
                        seeds.append((packet, violation.description))
                    except Exception as e:
                        print(f"生成 {violation.description} 时出错: {e}")
        
        return seeds
    
    def generate_comprehensive_corpus(self) -> List[Tuple[bytes, str]]:
        """生成全面的种子语料库"""
        all_seeds = []
        
        print("生成全面的DNS畸形数据包语料库...")
        
        # 为每个违规策略生成样本
        for violation in self.psm.violations:
            generator_func = getattr(self.generator, violation.generator_func, None)
            if generator_func:
                print(f"生成 {violation.description} 样本...")
                for i in range(3):  # 每种违规生成3个样本
                    try:
                        packet = generator_func()
                        all_seeds.append((packet, f"{violation.description} (样本{i+1})"))
                    except Exception as e:
                        print(f"  生成失败: {e}")
            else:
                print(f"  警告: 未找到生成器函数 {violation.generator_func}")
        
        # 生成组合式畸形数据包
        print("生成组合式畸形数据包...")
        for combo_name, combo_func in self.combo_generators.items():
            print(f"生成 {combo_name} 样本...")
            for i in range(2):  # 每种组合生成2个样本
                try:
                    packet = combo_func()
                    # 从函数文档字符串中提取策略信息
                    import inspect
                    doc = inspect.getdoc(combo_func)
                    if doc and "策略[" in doc:
                        strategy_part = doc.split("策略[")[1].split("]")[0]
                        # 将策略列表转换为更清晰的描述
                        strategies = [s.strip() for s in strategy_part.split(',')]
                        strategy_desc = " + ".join(strategies)
                        description = f"头部违规组合: {strategy_desc} (样本{i+1})"
                    else:
                        description = f"{combo_name} (样本{i+1})"
                    all_seeds.append((packet, description))
                except Exception as e:
                    print(f"  组合生成失败: {e}")
        
        print("生成跨策略组合攻击...")
        cross_seeds = self.generate_cross_strategy_seeds(count_per_attack=3)
        all_seeds.extend(cross_seeds)
        
        self.seed_corpus = list(all_seeds)
        return all_seeds
    
    def generate_combo_seeds(self, count_per_combo: int = 3) -> List[Tuple[bytes, str]]:
        """专门生成组合式畸形数据包"""
        combo_seeds = []
        
        print(f"生成组合式畸形DNS数据包，每种类型{count_per_combo}个...")
        
        for combo_name, combo_func in self.combo_generators.items():
            print(f"生成 {combo_name}...")
            for i in range(count_per_combo):
                try:
                    packet = combo_func()
                    # 从函数文档字符串中提取策略信息
                    import inspect
                    doc = inspect.getdoc(combo_func)
                    if doc and "策略[" in doc:
                        strategy_part = doc.split("策略[")[1].split("]")[0]
                        # 根据组合类型生成不同的描述
                        strategies = [s.strip() for s in strategy_part.split(',')]
                        strategy_desc = " + ".join(strategies)
                        if "头部违规" in combo_name:
                            description = f"头部违规组合: {strategy_desc} (样本{i+1})"
                        elif "域名违规" in combo_name:
                            description = f"域名违规组合: {strategy_desc} (样本{i+1})"
                        elif "EDNS违规" in combo_name:
                            description = f"EDNS违规组合: {strategy_desc} (样本{i+1})"
                        elif "极端" in combo_name:
                            description = f"极端违规组合: {strategy_desc} (样本{i+1})"
                        else:
                            description = f"组合策略: {strategy_desc} (样本{i+1})"
                    else:
                        description = f"{combo_name} (样本{i+1})"
                    combo_seeds.append((packet, description))
                except Exception as e:
                    print(f"  生成失败: {e}")
        
        return combo_seeds
    
    def generate_cross_strategy_seeds(self, count_per_attack: int = 2) -> List[Tuple[bytes, str]]:
        """生成跨策略组合攻击种子数据包"""
        cross_seeds = []
        
        print(f"生成跨策略组合攻击数据包，每种攻击{count_per_attack}个...")
        
        for attack_name, attack_func in self.cross_strategy_generators.items():
            print(f"生成 {attack_name}...")
            for i in range(count_per_attack):
                try:
                    packet = attack_func()
                    # 从函数文档字符串中提取策略信息
                    import inspect
                    doc = inspect.getdoc(attack_func)
                    if doc and "策略[" in doc:
                        strategy_part = doc.split("策略[")[1].split("]")[0]
                        strategies = [s.strip() for s in strategy_part.split(',')]
                        strategy_desc = " + ".join(strategies)
                        description = f"跨策略攻击[{attack_name}]: {strategy_desc} (样本{i+1})"
                    else:
                        description = f"跨策略攻击[{attack_name}] (样本{i+1})"
                    cross_seeds.append((packet, description))
                except Exception as e:
                    print(f"  生成失败: {e}")
        
        return cross_seeds
    
    def generate_high_risk_corpus(self) -> List[Tuple[bytes, str]]:
        """生成高风险种子语料库，包含跨策略组合"""
        high_risk_seeds = []
        
        print("生成高风险DNS攻击语料库...")
        
        # 1. 生成高严重性单一违规
        print("1. 生成高严重性单一违规...")
        high_severity_seeds = self.generate_high_severity_seeds(count_per_violation=3)
        high_risk_seeds.extend(high_severity_seeds)
        
        # 2. 生成原有组合式违规
        print("2. 生成原有组合式违规...")
        combo_seeds = self.generate_combo_seeds(count_per_combo=2)
        high_risk_seeds.extend(combo_seeds)
        
        # 3. 生成跨策略组合攻击
        print("3. 生成跨策略组合攻击...")
        cross_seeds = self.generate_cross_strategy_seeds(count_per_attack=3)
        high_risk_seeds.extend(cross_seeds)
        
        # 4. 生成随机组合攻击
        print("4. 生成随机组合攻击...")
        random_combos = self.generate_random_combinations(count=10)
        high_risk_seeds.extend(random_combos)
        
        self.seed_corpus = high_risk_seeds
        return high_risk_seeds
    
    def generate_random_combinations(self, count: int = 10) -> List[Tuple[bytes, str]]:
        """生成随机的策略组合攻击"""
        random_seeds = []
        
        # 获取高严重性违规策略
        high_severity_violations = self.psm.get_high_severity_violations()
        
        print(f"生成{count}个随机策略组合...")
        
        for i in range(count):
            try:
                # 随机选择2-4个高严重性违规策略进行组合
                num_violations = random.randint(2, 4)
                selected_violations = random.sample(high_severity_violations, 
                                                  min(num_violations, len(high_severity_violations)))
                
                # 生成组合攻击
                packet = self._generate_random_combo_attack(selected_violations)
                # 提取违规策略名称
                strategy_names = []
                for v in selected_violations:
                    # 从描述中提取核心策略名称
                    if "极大的QDCOUNT值" in v.description:
                        strategy_names.append("极大QDCOUNT")
                    elif "压缩指针越界" in v.description:
                        strategy_names.append("压缩指针越界")
                    elif "压缩指针循环引用" in v.description:
                        strategy_names.append("压缩指针循环")
                    elif "域名长度超过255字节" in v.description:
                        strategy_names.append("超长域名")
                    elif "单个标签超过63字节" in v.description:
                        strategy_names.append("超长标签")
                    elif "域名标签长度错误" in v.description:
                        strategy_names.append("标签长度错误")
                    elif "QDCOUNT与实际Question数量不匹配" in v.description:
                        strategy_names.append("QDCOUNT不匹配")
                    elif "QDCOUNT为0的查询" in v.description:
                        strategy_names.append("QDCOUNT为0")
                    elif "超大UDP数据包" in v.description:
                        strategy_names.append("超大UDP")
                    else:
                        strategy_names.append(v.description)
                
                strategy_desc = " + ".join(strategy_names)
                description = f"随机组合攻击{i+1}: {strategy_desc}"
                random_seeds.append((packet, description))
                
            except Exception as e:
                print(f"  生成随机组合{i+1}失败: {e}")
        
        return random_seeds
    
    def _generate_random_combo_attack(self, violations: List) -> bytes:
        """生成随机组合攻击数据包"""
        builder = DNSPacketBuilder()
        
        # 基础头部设置
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)
        builder.set_header_field("Opcode", 0, 17, 4)
        builder.set_header_field("AA", 0, 21, 1)
        builder.set_header_field("TC", 0, 22, 1)
        builder.set_header_field("RD", 1, 23, 1)
        builder.set_header_field("RA", 0, 24, 1)
        builder.set_header_field("Z", 0, 25, 3)
        builder.set_header_field("RCODE", 0, 28, 4)
        builder.set_header_field("QDCOUNT", 1, 32, 16)
        builder.set_header_field("ANCOUNT", 0, 48, 16)
        builder.set_header_field("NSCOUNT", 0, 64, 16)
        builder.set_header_field("ARCOUNT", 0, 80, 16)
        
        # 应用每个违规策略的部分特征
        malformed_parts = []
        
        for violation in violations:
            try:
                # 根据违规类型添加相应的恶意特征
                if "极大的QDCOUNT值" in violation.description:
                    builder.set_header_field("QDCOUNT", random.choice([32767, 65535]), 32, 16)
                    
                elif "压缩指针越界" in violation.description:
                    overflow_ptr = 0xC000 | random.randint(5000, 65535)
                    malformed_parts.append(struct.pack("!H", overflow_ptr))
                    
                elif "压缩指针循环引用" in violation.description:
                    # 添加循环引用指针
                    current_pos = 12 + len(malformed_parts) * 2
                    loop_ptr = 0xC000 | current_pos
                    malformed_parts.append(struct.pack("!H", loop_ptr))
                    
                elif "域名长度超过255字节" in violation.description:
                    # 添加超长标签
                    oversized_label = "x" * random.randint(70, 100)
                    malformed_parts.extend([len(oversized_label).to_bytes(1, 'big'), oversized_label.encode('ascii')])
                    
                elif "单个标签超过63字节" in violation.description:
                    oversized_label = "y" * random.randint(64, 80)
                    malformed_parts.extend([len(oversized_label).to_bytes(1, 'big'), oversized_label.encode('ascii')])
                    
                elif "域名标签长度错误" in violation.description:
                    # 错误的长度声明
                    malformed_parts.extend([b'\x64', b'short'])  # 声明100字节但只有5字节
                    
                elif "QDCOUNT与实际Question数量不匹配" in violation.description:
                    builder.set_header_field("QDCOUNT", random.randint(2, 10), 32, 16)
                    
                elif "QDCOUNT为0的查询" in violation.description:
                    builder.set_header_field("QDCOUNT", 0, 32, 16)
                    
                elif "超大UDP数据包" in violation.description:
                    builder.set_header_field("ARCOUNT", 1, 80, 16)
                    
            except Exception as e:
                print(f"    应用违规 {violation.description} 失败: {e}")
        
        # 构建域名部分
        domain_data = bytearray()
        if malformed_parts:
            for part in malformed_parts:
                if isinstance(part, bytes):
                    domain_data.extend(part)
                elif isinstance(part, int):
                    domain_data.append(part)
        
        # 如果没有恶意部分，添加基础域名
        if not domain_data:
            domain_data = builder.encode_domain_name("test.example.com")
        else:
            domain_data.append(0)  # 域名结束符
        
        builder.question = domain_data
        builder.question.extend(struct.pack("!HH", 1, 1))
        
        # 如果需要EDNS记录
        for violation in violations:
            if "超大UDP数据包" in violation.description:
                opt_record = bytearray()
                opt_record.append(0)
                opt_record.extend(struct.pack("!H", 41))
                opt_record.extend(struct.pack("!H", 65535))
                opt_record.extend(struct.pack("!L", 0))
                
                # 添加大量填充数据
                padding_size = random.randint(3000, 5000)
                padding_data = struct.pack("!HH", 12, padding_size) + b"\x00" * padding_size
                opt_record.extend(struct.pack("!H", len(padding_data)))
                opt_record.extend(padding_data)
                
                builder.additional = opt_record
                break
        
        return builder.build_packet()
    
    def save_corpus_to_file(self, filename: str):
        """保存种子语料库到文件"""
        import pickle
        
        with open(filename, 'wb') as f:
            pickle.dump(self.seed_corpus, f)
        
        print(f"种子语料库已保存到 {filename}")
        print(f"共包含 {len(self.seed_corpus)} 个畸形数据包样本")
    
    def get_corpus_stats(self) -> Dict[str, int]:
        """获取语料库统计信息"""
        if not self.seed_corpus:
            return {}
        
        stats = {}
        combo_stats = {}
        
        for packet, description in self.seed_corpus:
            violation_type = description.split(' (')[0]  # 提取违规类型
            
            if violation_type.startswith('combo_'):
                combo_stats[violation_type] = combo_stats.get(violation_type, 0) + 1
            else:
                stats[violation_type] = stats.get(violation_type, 0) + 1
        
        # 合并统计信息
        all_stats = {**stats}
        if combo_stats:
            all_stats["=== 组合式违规 ==="] = 0
            all_stats.update(combo_stats)
        
        return all_stats
    
    # ===== 跨策略组合攻击生成器 =====
    
    def _generate_buffer_overflow_attack(self, **kwargs) -> bytes:
        """生成缓冲区溢出攻击组合：策略[极大QDCOUNT值, 单个标签超过63字节, 压缩指针越界, 无效QTYPE/QCLASS]"""
        builder = DNSPacketBuilder()
        
        # 基础头部设置
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)
        builder.set_header_field("Opcode", 0, 17, 4)
        builder.set_header_field("AA", 0, 21, 1)
        builder.set_header_field("TC", 0, 22, 1)
        builder.set_header_field("RD", 1, 23, 1)
        builder.set_header_field("RA", 0, 24, 1)
        builder.set_header_field("Z", 0, 25, 3)
        builder.set_header_field("RCODE", 0, 28, 4)
        
        # 组合1: 极大的QDCOUNT值
        huge_qdcount = random.choice([32767, 65535, 65534])
        builder.set_header_field("QDCOUNT", huge_qdcount, 32, 16)
        builder.set_header_field("ANCOUNT", 0, 48, 16)
        builder.set_header_field("NSCOUNT", 0, 64, 16)
        builder.set_header_field("ARCOUNT", 0, 80, 16)
        
        # 组合2: 构造超大域名 + 压缩指针越界
        malformed_domain = bytearray()
        
        # 创建多个超长标签
        for i in range(5):
            oversized_label = "A" * random.randint(70, 100)  # 超过63字节限制
            malformed_domain.append(len(oversized_label))
            malformed_domain.extend(oversized_label.encode('ascii'))
        
        # 添加多个越界压缩指针
        for i in range(3):
            overflow_ptr = 0xC000 | random.randint(10000, 65535)
            malformed_domain.extend(struct.pack("!H", overflow_ptr))
        
        builder.question = malformed_domain
        builder.question.extend(struct.pack("!HH", 65535, 65535))  # 无效QTYPE/QCLASS
        
        return builder.build_packet()
    
    def _generate_memory_corruption_attack(self, **kwargs) -> bytes:
        """生成内存破坏攻击组合：策略[压缩循环, 错误标签长度, 二进制数据]"""
        builder = DNSPacketBuilder()
        
        # 基础头部设置
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)
        builder.set_header_field("Opcode", 0, 17, 4)
        builder.set_header_field("AA", 0, 21, 1)
        builder.set_header_field("TC", 0, 22, 1)
        builder.set_header_field("RD", 1, 23, 1)
        builder.set_header_field("RA", 0, 24, 1)
        builder.set_header_field("Z", 0, 25, 3)
        builder.set_header_field("RCODE", 0, 28, 4)
        builder.set_header_field("QDCOUNT", 1, 32, 16)
        builder.set_header_field("ANCOUNT", 0, 48, 16)
        builder.set_header_field("NSCOUNT", 0, 64, 16)
        builder.set_header_field("ARCOUNT", 0, 80, 16)
        
        # 组合1: 压缩循环 + 错误标签长度 + 二进制数据
        question_start = 12
        malformed_domain = bytearray()
        
        # 第一个标签: 声明错误长度的二进制数据
        malformed_domain.append(200)  # 声明200字节
        binary_data = bytearray([0xFF, 0xFE, 0xFD, 0x00, 0x01, 0x02])  # 实际只有6字节
        malformed_domain.extend(binary_data)
        
        # 第二个标签: 创建压缩循环
        ptr1_pos = len(malformed_domain) + question_start
        malformed_domain.extend(struct.pack("!H", 0xC000 | (ptr1_pos + 4)))  # 指向下一个指针
        
        # 第三个标签: 循环回第二个指针
        malformed_domain.extend(struct.pack("!H", 0xC000 | ptr1_pos))  # 循环引用
        
        # 添加更多二进制垃圾数据
        malformed_domain.extend(b"\x80\x81\x82\x83\x84\x85\x86\x87")
        
        builder.question = malformed_domain
        builder.question.extend(struct.pack("!HH", 1, 1))
        
        return builder.build_packet()
    
    def _generate_parser_confusion_attack(self, **kwargs) -> bytes:
        """生成解析器混淆攻击：策略[QDCOUNT不匹配, 多重违规标志, 无效EDNS]"""
        builder = DNSPacketBuilder()
        
        # 组合1: 多重头部违规
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)  # 查询
        builder.set_header_field("Opcode", random.choice([7, 8, 15]), 17, 4)  # 无效Opcode
        builder.set_header_field("AA", 1, 21, 1)  # 查询中设置AA
        builder.set_header_field("TC", 1, 22, 1)  # 设置TC但数据包小
        builder.set_header_field("RD", 1, 23, 1)
        builder.set_header_field("RA", 1, 24, 1)  # 查询中设置RA
        builder.set_header_field("Z", random.randint(1, 7), 25, 3)  # Z非零
        builder.set_header_field("RCODE", random.randint(1, 5), 28, 4)  # 查询中非零RCODE
        
        # 组合2: QDCOUNT不匹配
        builder.set_header_field("QDCOUNT", 5, 32, 16)  # 声明5个问题
        builder.set_header_field("ANCOUNT", random.randint(1, 10), 48, 16)  # 查询中非零ANCOUNT
        builder.set_header_field("NSCOUNT", random.randint(1, 5), 64, 16)  # 查询中非零NSCOUNT
        builder.set_header_field("ARCOUNT", 1, 80, 16)  # 包含EDNS
        
        # 只添加一个问题，与QDCOUNT不匹配
        builder.question = builder.encode_domain_name("test.example.com")
        builder.question.extend(struct.pack("!HH", 65000, 65000))  # 无效QTYPE/QCLASS
        
        # 组合3: 无效的EDNS记录
        opt_record = bytearray()
        opt_record.append(0)  # Root domain
        opt_record.extend(struct.pack("!H", 50))  # 错误的OPT type (应该41)
        opt_record.extend(struct.pack("!H", 100))  # UDP size < 512
        
        # 错误的EDNS版本和Z字段
        invalid_version = random.randint(1, 255)
        invalid_z = random.randint(1, 32767)
        ttl = (15 << 24) | (invalid_version << 16) | invalid_z  # 极大Extended RCODE
        opt_record.extend(struct.pack("!L", ttl))
        opt_record.extend(struct.pack("!H", 0))  # RDLENGTH
        
        builder.additional = opt_record
        return builder.build_packet()
    
    def _generate_resource_exhaustion_attack(self, **kwargs) -> bytes:
        """生成资源耗尽攻击：策略[超大UDP, 极大计数, 复杂域名]"""
        builder = DNSPacketBuilder()
        
        # 基础头部
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)
        builder.set_header_field("Opcode", 0, 17, 4)
        builder.set_header_field("AA", 0, 21, 1)
        builder.set_header_field("TC", 0, 22, 1)
        builder.set_header_field("RD", 1, 23, 1)
        builder.set_header_field("RA", 0, 24, 1)
        builder.set_header_field("Z", 0, 25, 3)
        builder.set_header_field("RCODE", 0, 28, 4)
        
        # 组合1: 极大计数值
        builder.set_header_field("QDCOUNT", 65535, 32, 16)
        builder.set_header_field("ANCOUNT", 65535, 48, 16)
        builder.set_header_field("NSCOUNT", 65535, 64, 16)
        builder.set_header_field("ARCOUNT", 1, 80, 16)
        
        # 组合2: 构造复杂的超长域名
        complex_domain = bytearray()
        # 创建嵌套的超长标签链
        for i in range(10):
            label = f"verylongsubdomain{i}" * 5  # 约100字节的标签
            complex_domain.append(min(len(label), 255))
            complex_domain.extend(label[:255].encode('ascii'))
        
        complex_domain.append(0)  # 结束符
        builder.question = complex_domain
        builder.question.extend(struct.pack("!HH", 255, 1))  # ANY查询
        
        # 组合3: 超大EDNS记录
        opt_record = bytearray()
        opt_record.append(0)
        opt_record.extend(struct.pack("!H", 41))
        opt_record.extend(struct.pack("!H", 65535))  # 最大UDP size
        opt_record.extend(struct.pack("!L", 0))
        
        # 添加超大填充数据
        padding_size = random.randint(8000, 10000)
        padding_data = bytearray()
        padding_data.extend(struct.pack("!HH", 12, padding_size))  # Padding option
        padding_data.extend(b"\x00" * padding_size)
        
        opt_record.extend(struct.pack("!H", len(padding_data)))
        opt_record.extend(padding_data)
        
        builder.additional = opt_record
        return builder.build_packet()
    
    def _generate_compression_bomb_attack(self, **kwargs) -> bytes:
        """生成压缩炸弹攻击：策略[多层压缩指针, 循环引用, 超长展开]"""
        builder = DNSPacketBuilder()
        
        # 基础头部
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)
        builder.set_header_field("Opcode", 0, 17, 4)
        builder.set_header_field("AA", 0, 21, 1)
        builder.set_header_field("TC", 0, 22, 1)
        builder.set_header_field("RD", 1, 23, 1)
        builder.set_header_field("RA", 0, 24, 1)
        builder.set_header_field("Z", 0, 25, 3)
        builder.set_header_field("RCODE", 0, 28, 4)
        builder.set_header_field("QDCOUNT", 1, 32, 16)
        builder.set_header_field("ANCOUNT", 0, 48, 16)
        builder.set_header_field("NSCOUNT", 0, 64, 16)
        builder.set_header_field("ARCOUNT", 0, 80, 16)
        
        # 构造压缩炸弹：多层嵌套的压缩指针
        question_start = 12
        bomb_domain = bytearray()
        
        # 第一层：基础域名
        base_label = "a" * 63  # 最大标签长度
        bomb_domain.append(63)
        bomb_domain.extend(base_label.encode('ascii'))
        
        # 第二层：指向第一层的压缩指针
        level1_pos = question_start
        bomb_domain.extend(struct.pack("!H", 0xC000 | level1_pos))
        
        # 第三层：指向第二层，形成深度嵌套
        level2_pos = question_start + 64
        bomb_domain.extend(struct.pack("!H", 0xC000 | level2_pos))
        
        # 第四层：创建多个指向不同层的指针
        for i in range(5):
            target_pos = question_start + (i * 2)
            bomb_domain.extend(struct.pack("!H", 0xC000 | target_pos))
        
        # 添加一个循环引用
        current_pos = question_start + len(bomb_domain)
        bomb_domain.extend(struct.pack("!H", 0xC000 | current_pos))  # 自引用
        
        builder.question = bomb_domain
        builder.question.extend(struct.pack("!HH", 1, 1))
        
        return builder.build_packet()
    
    def _generate_multi_vector_attack(self, **kwargs) -> bytes:
        """生成多向量攻击：策略[极端头部违规, 极端计数违规, 极端域名违规, 极端EDNS违规]"""
        builder = DNSPacketBuilder()
        
        # 组合1: 极端头部违规
        builder.set_header_field("ID", 65535, 0, 16)
        builder.set_header_field("QR", 0, 16, 1)
        builder.set_header_field("Opcode", 15, 17, 4)  # 最大Opcode
        builder.set_header_field("AA", 1, 21, 1)  # 查询中设置AA
        builder.set_header_field("TC", 1, 22, 1)  # 假截断
        builder.set_header_field("RD", 1, 23, 1)
        builder.set_header_field("RA", 1, 24, 1)  # 查询中设置RA
        builder.set_header_field("Z", 7, 25, 3)  # 最大Z值
        builder.set_header_field("RCODE", 15, 28, 4)  # 最大RCODE
        
        # 组合2: 极端计数违规
        builder.set_header_field("QDCOUNT", 0, 32, 16)  # QDCOUNT为0
        builder.set_header_field("ANCOUNT", 65535, 48, 16)
        builder.set_header_field("NSCOUNT", 65535, 64, 16)
        builder.set_header_field("ARCOUNT", 1, 80, 16)
        
        # 组合3: 极端域名违规（即使QDCOUNT为0也添加）
        extreme_domain = bytearray()
        
        # 错误的标签长度声明
        extreme_domain.append(255)  # 声明255字节
        extreme_domain.extend(b"short")  # 实际只有5字节
        
        # 二进制垃圾数据
        extreme_domain.extend(b"\xFF\xFE\xFD\xFC\x00\x01\x02\x03\x80\x81\x82\x83")
        
        # 多个越界指针
        for i in range(10):
            ptr = 0xC000 | (65535 - i)
            extreme_domain.extend(struct.pack("!H", ptr))
        
        builder.question = extreme_domain
        builder.question.extend(struct.pack("!HH", 65535, 65535))
        
        # 组合4: 极端EDNS违规
        opt_record = bytearray()
        opt_record.append(0)
        opt_record.extend(struct.pack("!H", 65535))  # 错误的OPT type
        opt_record.extend(struct.pack("!H", 1))  # 极小UDP size
        
        # 极端TTL字段
        extreme_ttl = 0xFFFFFFFF  # 全1
        opt_record.extend(struct.pack("!L", extreme_ttl))
        
        # 恶意选项数据
        malicious_options = bytearray()
        for i in range(500):  # 大量选项
            malicious_options.extend(struct.pack("!HH", 65535, 10))
            malicious_options.extend(b"\xFF" * 10)
        
        opt_record.extend(struct.pack("!H", len(malicious_options)))
        opt_record.extend(malicious_options)
        
        builder.additional = opt_record
        return builder.build_packet()
    
    def _generate_state_machine_attack(self, **kwargs) -> bytes:
        """生成状态机攻击：策略[矛盾计数设置, 畸形域名, 压缩指针指向前方, 无效EDNS记录]"""
        builder = DNSPacketBuilder()
        
        # 基础头部 - 设计为混淆解析器状态
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)  # 查询
        builder.set_header_field("Opcode", 2, 17, 4)  # STATUS查询
        builder.set_header_field("AA", 1, 21, 1)  # 不应在查询中设置
        builder.set_header_field("TC", 0, 22, 1)
        builder.set_header_field("RD", 0, 23, 1)  # STATUS查询通常不递归
        builder.set_header_field("RA", 1, 24, 1)  # 不应在查询中设置
        builder.set_header_field("Z", random.randint(1, 7), 25, 3)
        builder.set_header_field("RCODE", 0, 28, 4)
        
        # 组合1: 矛盾的计数设置
        builder.set_header_field("QDCOUNT", 2, 32, 16)  # 声明2个问题
        builder.set_header_field("ANCOUNT", 5, 48, 16)  # 查询中不应有答案
        builder.set_header_field("NSCOUNT", 3, 64, 16)  # 查询中不应有权威
        builder.set_header_field("ARCOUNT", 2, 80, 16)  # 包含附加记录
        
        # 组合2: 第一个问题 - 正常但使用特殊查询类型
        # builder.question.extend(builder.encode_domain_name("version.bind"))
        # builder.question.extend(struct.pack("!HH", 16, 3))  # TXT record, CH class
        
        # 第二个问题 - 畸形域名
        malformed_name = bytearray()
        malformed_name.append(100)  # 声明100字节标签
        malformed_name.extend(b"actuallyshort")  # 实际只有13字节
        # 添加压缩指针指向前面的域名
        malformed_name.extend(struct.pack("!H", 0xC00C))  # 指向第一个域名
        
        builder.question.extend(malformed_name)
        builder.question.extend(struct.pack("!HH", 252, 1))  # AXFR, IN class (不匹配)
        
        # 组合3: 第一个附加记录 - 正常OPT
        opt_record1 = bytearray()
        opt_record1.append(0)
        opt_record1.extend(struct.pack("!H", 41))
        opt_record1.extend(struct.pack("!H", 4096))
        opt_record1.extend(struct.pack("!L", 0))
        opt_record1.extend(struct.pack("!H", 0))
        
        # 第二个附加记录 - 畸形OPT
        opt_record2 = bytearray()
        opt_record2.append(0)
        opt_record2.extend(struct.pack("!H", 42))  # 错误类型
        opt_record2.extend(struct.pack("!H", 100))  # 小于512
        invalid_ttl = (255 << 24) | (10 << 16) | 0xFFFF  # 无效版本+Z全1
        opt_record2.extend(struct.pack("!L", invalid_ttl))
        opt_record2.extend(struct.pack("!H", 0))
        
        builder.additional = opt_record1 + opt_record2
        return builder.build_packet()
    
    def _generate_amplification_attack(self, **kwargs) -> bytes:
        """生成放大攻击：策略[多个ANY查询, 大域名, 大EDNS缓冲区, COOKIE选项]"""
        builder = DNSPacketBuilder()
        
        # 基础头部
        builder.set_header_field("ID", random.randint(0, 65535), 0, 16)
        builder.set_header_field("QR", 0, 16, 1)
        builder.set_header_field("Opcode", 0, 17, 4)
        builder.set_header_field("AA", 0, 21, 1)
        builder.set_header_field("TC", 0, 22, 1)
        builder.set_header_field("RD", 1, 23, 1)
        builder.set_header_field("RA", 0, 24, 1)
        builder.set_header_field("Z", 0, 25, 3)
        builder.set_header_field("RCODE", 0, 28, 4)
        
        # 组合1: 多个ANY查询 + 大域名
        num_questions = random.randint(3, 7)
        builder.set_header_field("QDCOUNT", num_questions, 32, 16)
        builder.set_header_field("ANCOUNT", 0, 48, 16)
        builder.set_header_field("NSCOUNT", 0, 64, 16)
        builder.set_header_field("ARCOUNT", 1, 80, 16)
        
        # 添加多个ANY查询，每个使用不同的大域名
        amplification_domains = [
            "www.verylongdomainname.example.com",
            "mail.anotherlongdomainname.test.org", 
            "ftp.yetanotherlongdomainname.sample.net",
            "api.extremelylongsubdomainname.demo.info",
            "cdn.superlongdomainnameforcaching.trial.biz"
        ]
        
        for i in range(num_questions):
            domain = amplification_domains[i % len(amplification_domains)]
            # 为每个域名添加随机前缀使其更长
            prefix = "x" * random.randint(20, 50)
            full_domain = f"{prefix}.{domain}"
            
            builder.question.extend(builder.encode_domain_name(full_domain))
            builder.question.extend(struct.pack("!HH", 255, 1))  # ANY查询
        
        # 组合2: 大EDNS缓冲区声明
        opt_record = bytearray()
        opt_record.append(0)
        opt_record.extend(struct.pack("!H", 41))
        opt_record.extend(struct.pack("!H", 65535))  # 最大UDP缓冲区
        opt_record.extend(struct.pack("!L", 0))
        
        # 添加COOKIE选项以可能触发更多处理
        cookie_data = bytearray()
        cookie_data.extend(struct.pack("!HH", 10, 8))  # COOKIE选项
        cookie_data.extend(b"12345678")  # 8字节客户端cookie
        
        opt_record.extend(struct.pack("!H", len(cookie_data)))
        opt_record.extend(cookie_data)
        
        builder.additional = opt_record
        return builder.build_packet()


# if __name__ == "__main__":
#     # 创建种子生成器
#     generator = DNSSeedGenerator()
    
#     print("=== DNS畸形数据包种子生成器 ===\n")
    
#     # 生成高风险种子语料库（包含跨策略组合）
#     print("生成高风险种子语料库...")
#     high_risk_corpus = generator.generate_high_risk_corpus()
    
#     # 保存高风险语料库
#     high_risk_filename = "/Volumes/Nora/调研/DNS查询分析/code/dns_high_risk_corpus.pkl"
#     generator.save_corpus_to_file(high_risk_filename)
    
#     # 生成完整的种子语料库（包含所有类型）
#     print("\n生成完整种子语料库...")
#     full_corpus = generator.generate_comprehensive_corpus()
    
#     # 保存完整语料库
#     full_filename = "/Volumes/Nora/调研/DNS查询分析/code/dns_seed_corpus.pkl"
#     generator.seed_corpus = full_corpus  # 更新当前语料库
#     generator.save_corpus_to_file(full_filename)
    
#     # 显示统计信息
#     print("\n=== 高风险语料库统计 ===")
#     generator.seed_corpus = high_risk_corpus  # 切换到高风险语料库
#     high_risk_stats = generator.get_corpus_stats()
#     for violation_type, count in high_risk_stats.items():
#         if violation_type.startswith("==="):
#             print(f"\n{violation_type}")
#         else:
#             print(f"  {violation_type}: {count} 个样本")
    
#     print("\n=== 完整语料库统计 ===")
#     generator.seed_corpus = full_corpus  # 切换回完整语料库
#     full_stats = generator.get_corpus_stats()
#     for violation_type, count in full_stats.items():
#         if violation_type.startswith("==="):
#             print(f"\n{violation_type}")
#         else:
#             print(f"  {violation_type}: {count} 个样本")
    
#     # 显示总体信息
#     print(f"\n=== 生成结果汇总 ===")
#     print(f"高风险语料库: {len(high_risk_corpus)} 个攻击数据包")
#     print(f"完整语料库: {len(full_corpus)} 个畸形数据包")
    
#     if high_risk_corpus:
#         avg_size_high = sum(len(packet) for packet, _ in high_risk_corpus) / len(high_risk_corpus)
#         print(f"高风险数据包平均大小: {avg_size_high:.1f} 字节")
    
#     if full_corpus:
#         avg_size_full = sum(len(packet) for packet, _ in full_corpus) / len(full_corpus)
#         print(f"完整语料库平均大小: {avg_size_full:.1f} 字节")
    
#     print(f"\n文件保存位置:")
#     print(f"  高风险语料库: {high_risk_filename}")
#     print(f"  完整语料库: {full_filename}")
    
#     # 显示跨策略攻击类型
#     print(f"\n=== 跨策略攻击类型 ===")
#     for attack_name in generator.cross_strategy_generators.keys():
#         print(f"  - {attack_name}")
    
#     print("\n种子语料库生成完成！")
