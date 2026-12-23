"""
DNS原始字节解析器
不使用dns.message.from_wire,直接解析原始字节展示各个字段
"""
import struct
from typing import Dict, List, Tuple, Optional, Any
from dataclasses import dataclass


@dataclass
class DNSHeader:
    """DNS Header (12 bytes)"""
    transaction_id: int       # 16 bits
    flags: int                # 16 bits
    qr: int                   # 1 bit: 0=query, 1=response
    opcode: int               # 4 bits: 0=standard, 1=inverse, 2=status
    aa: int                   # 1 bit: Authoritative Answer
    tc: int                   # 1 bit: Truncated
    rd: int                   # 1 bit: Recursion Desired
    ra: int                   # 1 bit: Recursion Available
    z: int                    # 3 bits: Reserved (must be 0)
    rcode: int                # 4 bits: Response Code
    qdcount: int              # 16 bits: Question Count
    ancount: int              # 16 bits: Answer Count
    nscount: int              # 16 bits: Authority Count
    arcount: int              # 16 bits: Additional Count

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            'transaction_id': f"0x{self.transaction_id:04x} ({self.transaction_id})",
            'flags': f"0x{self.flags:04x}",
            'qr': f"{self.qr} ({'Response' if self.qr else 'Query'})",
            'opcode': f"{self.opcode} ({self._opcode_name()})",
            'aa': f"{self.aa} ({'Authoritative' if self.aa else 'Non-authoritative'})",
            'tc': f"{self.tc} ({'Truncated' if self.tc else 'Not truncated'})",
            'rd': f"{self.rd} ({'Recursion desired' if self.rd else 'No recursion'})",
            'ra': f"{self.ra} ({'Recursion available' if self.ra else 'No recursion available'})",
            'z': f"{self.z} ({'RESERVED!' if self.z != 0 else 'OK'})",
            'rcode': f"{self.rcode} ({self._rcode_name()})",
            'qdcount': self.qdcount,
            'ancount': self.ancount,
            'nscount': self.nscount,
            'arcount': self.arcount,
        }

    def _opcode_name(self) -> str:
        """Opcode名称"""
        names = {
            0: 'QUERY', 1: 'IQUERY', 2: 'STATUS', 3: 'Reserved',
            4: 'NOTIFY', 5: 'UPDATE', 6: 'DSO'
        }
        return names.get(self.opcode, f'UNKNOWN/RESERVED({self.opcode})')

    def _rcode_name(self) -> str:
        """RCODE名称"""
        names = {
            0: 'NOERROR', 1: 'FORMERR', 2: 'SERVFAIL', 3: 'NXDOMAIN',
            4: 'NOTIMP', 5: 'REFUSED', 6: 'YXDOMAIN', 7: 'YXRRSET',
            8: 'NXRRSET', 9: 'NOTAUTH', 10: 'NOTZONE', 11: 'DSOTYPENI',
            16: 'BADVERS', 17: 'BADKEY', 18: 'BADTIME', 19: 'BADMODE',
            20: 'BADNAME', 21: 'BADALG', 22: 'BADTRUNC', 23: 'BADCOOKIE'
        }
        return names.get(self.rcode, f'UNKNOWN({self.rcode})')


@dataclass
class DNSQuestion:
    """DNS Question"""
    qname: str                # Domain name
    qname_bytes: bytes        # 原始字节
    qtype: int                # 16 bits
    qclass: int               # 16 bits
    offset: int               # 在数据包中的偏移

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            'qname': self.qname,
            'qname_hex': self.qname_bytes.hex(),
            'qtype': f"{self.qtype} ({self._qtype_name()})",
            'qclass': f"{self.qclass} ({self._qclass_name()})",
            'offset': self.offset,
        }

    def _qtype_name(self) -> str:
        """QTYPE名称"""
        types = {
            1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 12: 'PTR', 15: 'MX',
            16: 'TXT', 28: 'AAAA', 33: 'SRV', 41: 'OPT', 43: 'DS',
            46: 'RRSIG', 47: 'NSEC', 48: 'DNSKEY', 255: 'ANY'
        }
        return types.get(self.qtype, f'TYPE{self.qtype}')

    def _qclass_name(self) -> str:
        """QCLASS名称"""
        classes = {1: 'IN', 3: 'CH', 4: 'HS', 255: 'ANY'}
        return classes.get(self.qclass, f'CLASS{self.qclass}')


@dataclass
class DNSResourceRecord:
    """DNS Resource Record (Answer/Authority/Additional)"""
    name: str
    name_bytes: bytes
    rtype: int
    rclass: int
    ttl: int
    rdlength: int
    rdata: bytes
    offset: int

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            'name': self.name,
            'name_hex': self.name_bytes.hex(),
            'type': f"{self.rtype} ({self._type_name()})",
            'class': f"{self.rclass} ({self._class_name()})",
            'ttl': f"{self.ttl} seconds",
            'rdlength': self.rdlength,
            'rdata_hex': self.rdata.hex(),
            'rdata_decoded': self._decode_rdata(),
            'offset': self.offset,
        }

    def _type_name(self) -> str:
        """Type名称"""
        types = {
            1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 12: 'PTR', 15: 'MX',
            16: 'TXT', 28: 'AAAA', 33: 'SRV', 41: 'OPT', 43: 'DS',
            46: 'RRSIG', 47: 'NSEC', 48: 'DNSKEY', 255: 'ANY'
        }
        return types.get(self.rtype, f'TYPE{self.rtype}')

    def _class_name(self) -> str:
        """Class名称"""
        classes = {1: 'IN', 3: 'CH', 4: 'HS', 255: 'ANY'}
        return classes.get(self.rclass, f'CLASS{self.rclass}')

    def _decode_rdata(self) -> str:
        """尝试解码RDATA"""
        if self.rtype == 1 and len(self.rdata) == 4:  # A record
            return '.'.join(str(b) for b in self.rdata)
        elif self.rtype == 28 and len(self.rdata) == 16:  # AAAA record
            parts = [f"{self.rdata[i]:02x}{self.rdata[i+1]:02x}"
                    for i in range(0, 16, 2)]
            return ':'.join(parts)
        else:
            return f"<{len(self.rdata)} bytes>"


class RawDNSParser:
    """DNS原始字节解析器"""

    def __init__(self, data: bytes):
        """
        初始化解析器

        Args:
            data: DNS数据包的原始字节
        """
        self.data = data
        self.length = len(data)
        self.offset = 0
        self.header: Optional[DNSHeader] = None
        self.questions: List[DNSQuestion] = []
        self.answers: List[DNSResourceRecord] = []
        self.authorities: List[DNSResourceRecord] = []
        self.additionals: List[DNSResourceRecord] = []
        self.errors: List[str] = []

    def parse(self, format: str = 'dict') -> Any:
        """
        解析DNS数据包

        Args:
            format: 返回格式
                - 'dict': 完整字典 (默认,向后兼容)
                - 'readable': 易读字符串 (适合CSV/日志)
                - 'compact': 紧凑字典 (适合JSON存储)

        Returns:
            根据format参数返回不同格式的结果
        """
        try:
            # 1. 解析Header (12 bytes)
            self.header = self._parse_header()

            # 2. 解析Question Section
            for i in range(self.header.qdcount):
                try:
                    question = self._parse_question()
                    self.questions.append(question)
                except Exception as e:
                    self.errors.append(f"Question {i} parse error: {e}")
                    break

            # 3. 解析Answer Section
            for i in range(self.header.ancount):
                try:
                    answer = self._parse_resource_record()
                    self.answers.append(answer)
                except Exception as e:
                    self.errors.append(f"Answer {i} parse error: {e}")
                    break

            # 4. 解析Authority Section
            for i in range(self.header.nscount):
                try:
                    authority = self._parse_resource_record()
                    self.authorities.append(authority)
                except Exception as e:
                    self.errors.append(f"Authority {i} parse error: {e}")
                    break

            # 5. 解析Additional Section
            for i in range(self.header.arcount):
                try:
                    additional = self._parse_resource_record()
                    self.additionals.append(additional)
                except Exception as e:
                    self.errors.append(f"Additional {i} parse error: {e}")
                    break

        except Exception as e:
            self.errors.append(f"Fatal parse error: {e}")

        # 根据format返回不同格式
        if format == 'readable':
            return self.to_readable_string()
        elif format == 'compact':
            return self.to_compact_dict()
        else:  # 'dict' or default
            return self.to_dict()

    def _parse_header(self) -> DNSHeader:
        """解析DNS Header (12 bytes)"""
        if self.length < 12:
            raise ValueError(f"Packet too short: {self.length} bytes (need at least 12)")

        # 读取12字节header
        header_data = self.data[0:12]
        self.offset = 12

        # 解包
        txid, flags, qd, an, ns, ar = struct.unpack('!HHHHHH', header_data)

        # 解析flags字段
        qr = (flags >> 15) & 0x1
        opcode = (flags >> 11) & 0xF
        aa = (flags >> 10) & 0x1
        tc = (flags >> 9) & 0x1
        rd = (flags >> 8) & 0x1
        ra = (flags >> 7) & 0x1
        z = (flags >> 4) & 0x7
        rcode = flags & 0xF

        return DNSHeader(
            transaction_id=txid,
            flags=flags,
            qr=qr,
            opcode=opcode,
            aa=aa,
            tc=tc,
            rd=rd,
            ra=ra,
            z=z,
            rcode=rcode,
            qdcount=qd,
            ancount=an,
            nscount=ns,
            arcount=ar
        )

    def _parse_question(self) -> DNSQuestion:
        """解析Question"""
        start_offset = self.offset

        # 解析domain name
        qname, qname_bytes = self._parse_domain_name()

        # 读取QTYPE和QCLASS (各2字节)
        if self.offset + 4 > self.length:
            raise ValueError(f"Insufficient data for QTYPE/QCLASS at offset {self.offset}")

        qtype, qclass = struct.unpack('!HH', self.data[self.offset:self.offset + 4])
        self.offset += 4

        return DNSQuestion(
            qname=qname,
            qname_bytes=qname_bytes,
            qtype=qtype,
            qclass=qclass,
            offset=start_offset
        )

    def _parse_resource_record(self) -> DNSResourceRecord:
        """解析Resource Record"""
        start_offset = self.offset

        # 解析name
        name, name_bytes = self._parse_domain_name()

        # 读取TYPE, CLASS, TTL, RDLENGTH (10 bytes)
        if self.offset + 10 > self.length:
            raise ValueError(f"Insufficient data for RR fields at offset {self.offset}")

        rtype, rclass, ttl, rdlength = struct.unpack('!HHIH',
                                                     self.data[self.offset:self.offset + 10])
        self.offset += 10

        # 读取RDATA
        if self.offset + rdlength > self.length:
            raise ValueError(f"Insufficient data for RDATA at offset {self.offset}, need {rdlength} bytes")

        rdata = self.data[self.offset:self.offset + rdlength]
        self.offset += rdlength

        return DNSResourceRecord(
            name=name,
            name_bytes=name_bytes,
            rtype=rtype,
            rclass=rclass,
            ttl=ttl,
            rdlength=rdlength,
            rdata=rdata,
            offset=start_offset
        )

    def _parse_domain_name(self) -> Tuple[str, bytes]:
        """
        解析域名 (支持标签和压缩指针)

        Returns:
            (域名字符串, 原始字节)
        """
        start_offset = self.offset
        labels = []
        followed_pointer = False
        original_offset = self.offset
        max_jumps = 10  # 防止无限循环
        jumps = 0

        while True:
            if self.offset >= self.length:
                raise ValueError(f"Unexpected end of data while parsing domain name at offset {self.offset}")

            length_byte = self.data[self.offset]

            # 检查是否是压缩指针 (最高2位为11)
            if length_byte & 0xC0 == 0xC0:
                if self.offset + 1 >= self.length:
                    raise ValueError(f"Incomplete pointer at offset {self.offset}")

                # 读取指针 (14位偏移)
                pointer = struct.unpack('!H', self.data[self.offset:self.offset + 2])[0]
                pointer_offset = pointer & 0x3FFF

                if not followed_pointer:
                    original_offset = self.offset + 2
                    followed_pointer = True

                self.offset = pointer_offset
                jumps += 1

                if jumps > max_jumps:
                    raise ValueError(f"Too many pointer jumps (possible loop)")

                continue

            # 检查是否是结束标记
            if length_byte == 0:
                self.offset += 1
                break

            # 普通标签
            label_length = length_byte
            if self.offset + 1 + label_length > self.length:
                raise ValueError(f"Label extends beyond packet at offset {self.offset}")

            label = self.data[self.offset + 1:self.offset + 1 + label_length]
            try:
                labels.append(label.decode('ascii'))
            except:
                # 如果无法解码,使用hex表示
                labels.append(f"<0x{label.hex()}>")

            self.offset += 1 + label_length

        # 如果跟随了指针,恢复offset
        if followed_pointer:
            end_offset = original_offset
        else:
            end_offset = self.offset

        # 提取原始字节
        original_bytes = self.data[start_offset:end_offset]

        # 更新offset到正确位置
        self.offset = end_offset

        domain_name = '.'.join(labels) if labels else '<ROOT>'
        return domain_name, original_bytes

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典格式"""
        result = {
            'packet_info': {
                'total_length': self.length,
                'parsed_up_to': self.offset,
                'remaining_bytes': self.length - self.offset,
            },
            'errors': self.errors,
        }

        if self.header:
            result['header'] = self.header.to_dict()

        if self.questions:
            result['questions'] = [q.to_dict() for q in self.questions]

        if self.answers:
            result['answers'] = [a.to_dict() for a in self.answers]

        if self.authorities:
            result['authorities'] = [a.to_dict() for a in self.authorities]

        if self.additionals:
            result['additionals'] = [a.to_dict() for a in self.additionals]

        return result

    def to_readable_string(self) -> str:
        """
        转换为易读的字符串格式 (每个字段换行)
        返回多行格式,便于直接查看
        """
        lines = []

        # Header信息
        if self.header:
            h = self.header
            opcode_name = h._opcode_name()
            rcode_name = h._rcode_name()

            lines.append(f"Transaction ID: {h.transaction_id:#06x} ({h.transaction_id})")
            lines.append(f"QR: {h.qr} ({'Response' if h.qr else 'Query'})")
            lines.append(f"Opcode: {h.opcode} ({opcode_name})")
            lines.append(f"RCODE: {h.rcode} ({rcode_name})")

            # 标志位
            flags = []
            if h.aa: flags.append("AA")
            if h.tc: flags.append("TC")
            if h.rd: flags.append("RD")
            if h.ra: flags.append("RA")
            if h.z != 0: flags.append(f"Z={h.z}")
            if flags:
                lines.append(f"Flags: {', '.join(flags)}")

            lines.append(f"Questions: {h.qdcount}")
            lines.append(f"Answers: {h.ancount}")
            lines.append(f"Authority: {h.nscount}")
            lines.append(f"Additional: {h.arcount}")

        # Questions
        if self.questions:
            lines.append("")  # 空行分隔
            lines.append("Question Section:")
            for i, q in enumerate(self.questions[:5], 1):
                lines.append(f"  {i}. {q.qname} {q._qtype_name()} {q._qclass_name()}")
            if len(self.questions) > 5:
                lines.append(f"  ... (+{len(self.questions)-5} more)")

        # Answers
        if self.answers:
            lines.append("")
            lines.append("Answer Section:")
            for i, a in enumerate(self.answers[:5], 1):
                lines.append(f"  {i}. {a.name} {a._type_name()} (TTL={a.ttl})")
            if len(self.answers) > 5:
                lines.append(f"  ... (+{len(self.answers)-5} more)")

        # Authority
        if self.authorities:
            lines.append("")
            lines.append("Authority Section:")
            for i, a in enumerate(self.authorities[:3], 1):
                lines.append(f"  {i}. {a.name} {a._type_name()}")
            if len(self.authorities) > 3:
                lines.append(f"  ... (+{len(self.authorities)-3} more)")

        # Additional
        if self.additionals:
            lines.append("")
            lines.append("Additional Section:")
            for i, a in enumerate(self.additionals[:3], 1):
                lines.append(f"  {i}. {a.name} {a._type_name()}")
            if len(self.additionals) > 3:
                lines.append(f"  ... (+{len(self.additionals)-3} more)")

        # Errors
        if self.errors:
            lines.append("")
            lines.append(f"⚠️  Parsing Errors ({len(self.errors)}):")
            for i, err in enumerate(self.errors[:3], 1):
                lines.append(f"  {i}. {err}")
            if len(self.errors) > 3:
                lines.append(f"  ... (+{len(self.errors)-3} more)")

        return "\n".join(lines)

    def to_compact_dict(self) -> Dict[str, Any]:
        """
        转换为紧凑字典格式 (适合JSON序列化和CSV存储)
        只保留最重要的字段
        """
        result = {
            'len': self.length,
            'parsed': self.offset,
        }

        if self.header:
            h = self.header
            result['header'] = {
                'id': h.transaction_id,
                'qr': h.qr,
                'opcode': h.opcode,
                'rcode': h.rcode,
                'flags': f"{h.aa}{h.tc}{h.rd}{h.ra}",
                'counts': [h.qdcount, h.ancount, h.nscount, h.arcount]
            }

        if self.questions:
            result['questions'] = [
                {'name': q.qname, 'type': q.qtype, 'class': q.qclass}
                for q in self.questions
            ]

        if self.answers:
            result['answers'] = len(self.answers)

        if self.errors:
            result['errors'] = self.errors

        return result

    def print_detailed(self):
        """打印详细解析结果"""
        result = self.to_dict()

        print("=" * 80)
        print("DNS PACKET RAW PARSER")
        print("=" * 80)

        # Packet Info
        print("\n[PACKET INFO]")
        for key, value in result['packet_info'].items():
            print(f"  {key}: {value}")

        # Errors
        if result.get('errors'):
            print("\n[ERRORS]")
            for error in result['errors']:
                print(f"  ⚠️  {error}")

        # Header
        if 'header' in result:
            print("\n[HEADER] (12 bytes)")
            for key, value in result['header'].items():
                print(f"  {key:20s}: {value}")

        # Questions
        if 'questions' in result:
            print(f"\n[QUESTION SECTION] (Count: {len(result['questions'])})")
            for i, q in enumerate(result['questions'], 1):
                print(f"\n  Question #{i}:")
                for key, value in q.items():
                    print(f"    {key:15s}: {value}")

        # Answers
        if 'answers' in result:
            print(f"\n[ANSWER SECTION] (Count: {len(result['answers'])})")
            for i, a in enumerate(result['answers'], 1):
                print(f"\n  Answer #{i}:")
                for key, value in a.items():
                    print(f"    {key:15s}: {value}")

        # Authorities
        if 'authorities' in result:
            print(f"\n[AUTHORITY SECTION] (Count: {len(result['authorities'])})")
            for i, a in enumerate(result['authorities'], 1):
                print(f"\n  Authority #{i}:")
                for key, value in a.items():
                    print(f"    {key:15s}: {value}")

        # Additionals
        if 'additionals' in result:
            print(f"\n[ADDITIONAL SECTION] (Count: {len(result['additionals'])})")
            for i, a in enumerate(result['additionals'], 1):
                print(f"\n  Additional #{i}:")
                for key, value in a.items():
                    print(f"    {key:15s}: {value}")

        # Hex dump
        print("\n[HEX DUMP]")
        self._print_hex_dump()

        print("\n" + "=" * 80)

    def _print_hex_dump(self):
        """打印hex dump"""
        for i in range(0, min(self.length, 256), 16):  # 只打印前256字节
            hex_str = ' '.join(f'{b:02x}' for b in self.data[i:i+16])
            ascii_str = ''.join(chr(b) if 32 <= b < 127 else '.' for b in self.data[i:i+16])
            print(f"  {i:04x}:  {hex_str:48s}  {ascii_str}")
        if self.length > 256:
            print(f"  ... ({self.length - 256} more bytes)")


def parse_dns_packet(data: bytes, format: str = 'dict') -> Any:
    """
    便捷函数: 解析DNS数据包

    Args:
        data: DNS数据包原始字节
        format: 返回格式 ('dict', 'readable', 'compact')

    Returns:
        解析结果 (根据format返回不同类型)
    """
    parser = RawDNSParser(data)
    return parser.parse(format=format)


def main():
    """主函数 - 使用示例"""
    import sys

    if len(sys.argv) < 2:
        print("用法:")
        print("  方式1: python raw_dns_parser.py <hex_string>")
        print("  方式2: python raw_dns_parser.py --file <binary_file>")
        print("  方式3: 在代码中导入使用")
        print("\n示例:")
        print('  python raw_dns_parser.py "0x1234010000010000000000000377777706676f6f676c6503636f6d0000010001"')
        print('  python raw_dns_parser.py --file response.bin')
        sys.exit(1)

    # 读取数据
    if sys.argv[1] == '--file':
        with open(sys.argv[2], 'rb') as f:
            data = f.read()
    else:
        # 从hex字符串读取
        hex_str = sys.argv[1].replace('0x', '').replace(' ', '').replace('\\x', '')
        data = bytes.fromhex(hex_str)

    # 解析
    parser = RawDNSParser(data)
    parser.parse()
    parser.print_detailed()


# if __name__ == '__main__':
#     main()
