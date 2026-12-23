"""
DNS Protocol Specification Model (PSM)
定义DNS协议的字段约束、规则和违规生成策略
"""
import json
from dataclasses import dataclass, field
from typing import Dict, List, Tuple, Any, Optional, Union
from enum import Enum
import struct
import random


class FieldType(Enum):
    """DNS字段类型枚举"""
    BIT = "bit"
    UINT8 = "uint8" 
    UINT16 = "uint16"
    UINT32 = "uint32"
    DOMAIN_NAME = "domain_name"
    VARIABLE_DATA = "variable_data"


class ViolationType(Enum):
    """违规类型枚举"""
    INVALID_VALUE = "invalid_value"        # 无效值
    OUT_OF_RANGE = "out_of_range"         # 超出范围
    WRONG_LENGTH = "wrong_length"         # 错误长度
    MALFORMED_FORMAT = "malformed_format" # 格式错误
    CONTRADICTORY_FLAGS = "contradictory_flags"  # 标志位矛盾
    POINTER_OVERFLOW = "pointer_overflow"  # 指针越界
    COMPRESSION_LOOP = "compression_loop"  # 压缩循环


@dataclass
class FieldConstraint:
    """字段约束定义"""
    name: str
    field_type: FieldType
    bit_size: int
    valid_range: Optional[Tuple[int, int]] = None
    valid_values: Optional[List[int]] = None
    dependencies: List[str] = field(default_factory=list)
    constraints: List[str] = field(default_factory=list)


@dataclass
class ViolationStrategy:
    """违规策略定义"""
    violation_type: ViolationType
    target_fields: List[str]
    description: str
    generator_func: str
    severity: int = 1  # 1-5, 5为最严重


class DNSProtocolSpecModel:
    """DNS协议规范模型"""
    
    def __init__(self):
        self.fields = self._initialize_fields()
        self.violations = self._initialize_violations()
        
    def _initialize_fields(self) -> Dict[str, FieldConstraint]:
        """初始化DNS字段约束"""
        return {
            # Header Fields
            "ID": FieldConstraint("ID", FieldType.UINT16, 16, (0, 65535)),
            "QR": FieldConstraint("QR", FieldType.BIT, 1, (0, 1)),
            "Opcode": FieldConstraint("Opcode", FieldType.BIT, 4, (0, 15), [0, 1, 2]),
            "AA": FieldConstraint("AA", FieldType.BIT, 1, (0, 1), constraints=["response_only"]),
            "TC": FieldConstraint("TC", FieldType.BIT, 1, (0, 1)),
            "RD": FieldConstraint("RD", FieldType.BIT, 1, (0, 1)),
            "RA": FieldConstraint("RA", FieldType.BIT, 1, (0, 1), constraints=["response_only"]),
            "Z": FieldConstraint("Z", FieldType.BIT, 3, (0, 0), [0]),  # Must be 0
            "RCODE": FieldConstraint("RCODE", FieldType.BIT, 4, (0, 15)),
            "QDCOUNT": FieldConstraint("QDCOUNT", FieldType.UINT16, 16, (0, 65535)),
            "ANCOUNT": FieldConstraint("ANCOUNT", FieldType.UINT16, 16, (0, 65535)),
            "NSCOUNT": FieldConstraint("NSCOUNT", FieldType.UINT16, 16, (0, 65535)),
            "ARCOUNT": FieldConstraint("ARCOUNT", FieldType.UINT16, 16, (0, 65535)),
            
            # Question Fields
            "QNAME": FieldConstraint("QNAME", FieldType.DOMAIN_NAME, -1, constraints=["max_length_255"]),
            "QTYPE": FieldConstraint("QTYPE", FieldType.UINT16, 16, (1, 65535)),
            "QCLASS": FieldConstraint("QCLASS", FieldType.UINT16, 16, (1, 65535)),
            
            # EDNS0 Fields
            "OPT_NAME": FieldConstraint("OPT_NAME", FieldType.DOMAIN_NAME, 8, constraints=["root_domain"]),
            "OPT_TYPE": FieldConstraint("OPT_TYPE", FieldType.UINT16, 16, valid_values=[41]),
            "OPT_UDP_SIZE": FieldConstraint("OPT_UDP_SIZE", FieldType.UINT16, 16, (512, 65535)),
            "OPT_EXT_RCODE": FieldConstraint("OPT_EXT_RCODE", FieldType.UINT8, 8, (0, 255)),
            "OPT_VERSION": FieldConstraint("OPT_VERSION", FieldType.UINT8, 8, valid_values=[0]),
            "OPT_DO": FieldConstraint("OPT_DO", FieldType.BIT, 1, (0, 1)),
            "OPT_Z": FieldConstraint("OPT_Z", FieldType.BIT, 15, valid_values=[0]),
            "OPT_RDLENGTH": FieldConstraint("OPT_RDLENGTH", FieldType.UINT16, 16, (0, 65535)),
        }
    
    def _initialize_violations(self) -> List[ViolationStrategy]:
        """初始化违规策略"""
        return [
            # Header违规
            ViolationStrategy(ViolationType.INVALID_VALUE, ["Z"], 
                            "Z字段非零值", "generate_nonzero_z", 3),
            ViolationStrategy(ViolationType.CONTRADICTORY_FLAGS, ["QR", "AA"], 
                            "查询报文中设置AA标志", "generate_query_with_aa", 2),
            ViolationStrategy(ViolationType.CONTRADICTORY_FLAGS, ["QR", "RA"], 
                            "查询报文中设置RA标志", "generate_query_with_ra", 2),
            ViolationStrategy(ViolationType.OUT_OF_RANGE, ["Opcode"], 
                            "无效的Opcode值", "generate_invalid_opcode", 3),
            ViolationStrategy(ViolationType.INVALID_VALUE, ["RCODE"], 
                            "查询报文中非零RCODE", "generate_query_with_rcode", 2),
            
            # 计数字段违规
            ViolationStrategy(ViolationType.WRONG_LENGTH, ["QDCOUNT"], 
                            "QDCOUNT与实际Question数量不匹配", "generate_mismatched_qdcount", 4),
            ViolationStrategy(ViolationType.WRONG_LENGTH, ["ANCOUNT"], 
                            "查询报文中ANCOUNT非零", "generate_query_with_ancount", 3),
            ViolationStrategy(ViolationType.OUT_OF_RANGE, ["QDCOUNT"], 
                            "极大的QDCOUNT值", "generate_huge_qdcount", 5),
            ViolationStrategy(ViolationType.INVALID_VALUE, ["QDCOUNT"], 
                            "QDCOUNT为0的查询", "generate_zero_qdcount", 4),
            ViolationStrategy(ViolationType.WRONG_LENGTH, ["QDCOUNT"], 
                            "多个问题的查询", "generate_multiple_questions", 3),
            ViolationStrategy(ViolationType.WRONG_LENGTH, ["NSCOUNT"], 
                            "查询报文中NSCOUNT非零", "generate_query_with_nscount", 3),
            
            # 域名违规
            ViolationStrategy(ViolationType.MALFORMED_FORMAT, ["QNAME"], 
                            "域名标签长度错误", "generate_invalid_label_length", 4),
            ViolationStrategy(ViolationType.POINTER_OVERFLOW, ["QNAME"], 
                            "压缩指针越界", "generate_overflow_pointer", 5),
            ViolationStrategy(ViolationType.COMPRESSION_LOOP, ["QNAME"], 
                            "压缩指针循环引用", "generate_compression_loop", 5),
            ViolationStrategy(ViolationType.WRONG_LENGTH, ["QNAME"], 
                            "域名长度超过255字节", "generate_oversized_domain", 4),
            ViolationStrategy(ViolationType.MALFORMED_FORMAT, ["QNAME"], 
                            "二进制数据标签", "generate_binary_label", 3),
            ViolationStrategy(ViolationType.MALFORMED_FORMAT, ["QNAME"], 
                            "滥用.local域名", "generate_local_domain_abuse", 2),
            ViolationStrategy(ViolationType.MALFORMED_FORMAT, ["QNAME"], 
                            "滥用通配符域名", "generate_wildcard_abuse", 3),
            ViolationStrategy(ViolationType.OUT_OF_RANGE, ["QNAME"], 
                            "单个标签超过63字节", "generate_oversized_label", 4),
            
            # 特殊查询类型
            ViolationStrategy(ViolationType.MALFORMED_FORMAT, ["QTYPE"], 
                            "AXFR区域传输查询", "generate_axfr_query", 3),
            ViolationStrategy(ViolationType.MALFORMED_FORMAT, ["QTYPE"], 
                            "QTYPE=ANY查询", "generate_qtype_any", 2),
            ViolationStrategy(ViolationType.OUT_OF_RANGE, ["QTYPE"], 
                            "未知QTYPE查询", "generate_unknown_qtype", 3),
            
            # EDNS0违规
            ViolationStrategy(ViolationType.INVALID_VALUE, ["OPT_TYPE"], 
                            "OPT记录类型非41", "generate_invalid_opt_type", 3),
            ViolationStrategy(ViolationType.INVALID_VALUE, ["OPT_VERSION"], 
                            "EDNS版本非0", "generate_invalid_edns_version", 2),
            ViolationStrategy(ViolationType.INVALID_VALUE, ["OPT_Z"], 
                            "OPT记录Z字段非零", "generate_nonzero_opt_z", 3),
            ViolationStrategy(ViolationType.OUT_OF_RANGE, ["OPT_UDP_SIZE"], 
                            "UDP负载大小小于512", "generate_small_udp_size", 2),
            ViolationStrategy(ViolationType.MALFORMED_FORMAT, ["OPT_COOKIE"], 
                            "畸形COOKIE选项", "generate_malformed_cookie", 3),
            ViolationStrategy(ViolationType.OUT_OF_RANGE, ["OPT_UDP_SIZE"], 
                            "超大UDP数据包", "generate_oversized_udp_packet", 4),
            
            # 组合违规
            ViolationStrategy(ViolationType.CONTRADICTORY_FLAGS, ["TC", "QDCOUNT"], 
                            "TC=1但报文未截断", "generate_false_truncation", 3),
            ViolationStrategy(ViolationType.MALFORMED_FORMAT, ["QTYPE", "QCLASS"], 
                            "无效的QTYPE/QCLASS组合", "generate_invalid_type_class", 2),
            
            # 组合式违规
            ViolationStrategy(ViolationType.CONTRADICTORY_FLAGS, ["QR", "AA", "RA", "Z", "RCODE"], 
                            "组合头部违规", "generate_combo_header_violations", 5),
            ViolationStrategy(ViolationType.MALFORMED_FORMAT, ["QNAME", "QTYPE", "QCLASS"], 
                            "组合域名违规", "generate_combo_domain_violations", 5),
            ViolationStrategy(ViolationType.MALFORMED_FORMAT, ["OPT_TYPE", "OPT_VERSION", "OPT_Z"], 
                            "组合EDNS违规", "generate_combo_edns_violations", 5),
            ViolationStrategy(ViolationType.OUT_OF_RANGE, ["ID", "Opcode", "Z", "RCODE", "QDCOUNT", "ANCOUNT"], 
                            "极端组合违规", "generate_combo_extreme_violations", 5),
            
            # 高级攻击策略
            ViolationStrategy(ViolationType.MALFORMED_FORMAT, ["IP_FRAGMENT", "QNAME"], 
                            "超大DNS查询触发IP分片", "generate_fragmented_query", 5),
            ViolationStrategy(ViolationType.OUT_OF_RANGE, ["COMPUTATION"], 
                            "计算密集型DNS查询时序攻击", "generate_timing_attack", 4),
            ViolationStrategy(ViolationType.OUT_OF_RANGE, ["QNAME", "QTYPE"], 
                            "DNS服务器资源耗尽攻击", "generate_resource_exhaustion", 5),
        ]
    
    def get_field_constraint(self, field_name: str) -> Optional[FieldConstraint]:
        """获取字段约束"""
        return self.fields.get(field_name)
    
    def get_violations_for_field(self, field_name: str) -> List[ViolationStrategy]:
        """获取特定字段的违规策略"""
        return [v for v in self.violations if field_name in v.target_fields]
    
    def get_violations_by_type(self, violation_type: ViolationType) -> List[ViolationStrategy]:
        """按类型获取违规策略"""
        return [v for v in self.violations if v.violation_type == violation_type]
    
    def get_high_severity_violations(self, min_severity: int = 4) -> List[ViolationStrategy]:
        """获取高严重性违规策略"""
        return [v for v in self.violations if v.severity >= min_severity]
    
    def export_model(self) -> Dict[str, Any]:
        """导出模型为JSON格式"""
        return {
            "fields": {name: {
                "name": constraint.name,
                "field_type": constraint.field_type.value,
                "bit_size": constraint.bit_size,
                "valid_range": constraint.valid_range,
                "valid_values": constraint.valid_values,
                "dependencies": constraint.dependencies,
                "constraints": constraint.constraints
            } for name, constraint in self.fields.items()},
            "violations": [{
                "violation_type": v.violation_type.value,
                "target_fields": v.target_fields,
                "description": v.description,
                "generator_func": v.generator_func,
                "severity": v.severity
            } for v in self.violations]
        }


if __name__ == "__main__":
    # 创建PSM模型并导出
    psm = DNSProtocolSpecModel()
    model_data = psm.export_model()
    
    with open("/Volumes/Nora/调研/DNS查询分析/code/dns_psm_model.json", "w", encoding="utf-8") as f:
        json.dump(model_data, f, indent=2, ensure_ascii=False)
    
    print("DNS协议规范模型已创建并导出到 dns_psm_model.json")
    print(f"定义了 {len(psm.fields)} 个字段约束")
    print(f"定义了 {len(psm.violations)} 个违规策略")
    
    # 显示高严重性违规
    high_severity = psm.get_high_severity_violations()
    print(f"\n高严重性违规策略 ({len(high_severity)} 个):")
    for v in high_severity:
        print(f"  - {v.description} (严重性: {v.severity})")
