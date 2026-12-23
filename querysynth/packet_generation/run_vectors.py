import random
import struct
import pandas as pd
import json
import ast
import dns.message
import types
from tqdm import tqdm
import ipaddress
from ipaddress import ip_address
import os
import socket
import time
import datetime
import math
import string
import base64



def _create_incorrect_ipv6_ptr_qname(ipv6_addr_str: str) -> str:
    ipv6_obj = ipaddress.IPv6Address(ipv6_addr_str)
    ipv6_int = int(ipv6_obj)

    # Helper function to reverse bits of a given integer up to num_bits
    def reverse_bits(n, num_bits):
        result = 0
        for i in range(num_bits):
            if (n >> i) & 1:
                result |= (1 << (num_bits - 1 - i))
        return result

    # Reverse all 128 bits of the IPv6 address integer
    reversed_ipv6_int = reverse_bits(ipv6_int, 128)

    # Convert the reversed 128-bit integer to a 32-nibble (padded) hex string
    reversed_hex_str = f"{reversed_ipv6_int:032x}"
    
    # Format the hex string into the dotted PTR name format and append '.ip6.arpa'
    incorrect_ptr_name = '.'.join(list(reversed_hex_str)) + '.ip6.arpa'
    
    return incorrect_ptr_name

class MalformedGenerator:


    def create_padding(self, padding_size: int) -> bytearray:
            opt_record = bytearray()
            opt_record.append(0)  # Root domain
            opt_record.extend(struct.pack("!H", 41))  # OPT type
            opt_record.extend(struct.pack("!H", 4096))  # UDP size
            opt_record.extend(struct.pack("!L", 0))
            opt_record.extend(struct.pack("!L", 0))

            padding_size = padding_size
            padding_data = bytearray()
            padding_data.extend(struct.pack("!HH", 12, padding_size))  # Padding option
            padding_data.extend(b"\x00" * padding_size)
            
            opt_record.extend(struct.pack("!H", len(padding_data)))
            opt_record.extend(padding_data)
            
            return opt_record

class DNSPacketGenerator:
    pass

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
            #mask = ((1 << bit_length) - 1) << (8 - bit_pos - bit_length)
            mask = ((1 << bit_length) - 1) << (8 - bit_pos - bit_length)
            self.header[byte_offset] &= ~mask
            
            # 设置新值
            self.header[byte_offset] |= (value << (8 - bit_pos - bit_length))
    
    def encode_domain_name(self, domain: str, allow_compression: bool = True) -> bytearray:
        """编码域名"""
        domain = str(domain)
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

def generate_seeds(testname, csv_path=None, base_domain='example.com'):
    if csv_path is None:
        csv_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'corpus', 'vectors.csv')
    seeds = pd.read_csv(csv_path).fillna('')
    seeds = seeds.drop_duplicates(subset=['command'],keep='last')
    seeds = seeds[seeds['command']!='']


    print(seeds.shape)
    global global_qname
    #print(seeds)
    # seeds = list(seeds.command)[:]
    # seeds = [ast.literal_eval(i) for i in seeds]
    seeds = seeds.to_dict(orient='records')
    corpus = []
    for seed in tqdm(seeds):
        code_dict = ast.literal_eval(seed['command'])
        local_namespace = {}
        dummy_self = MalformedGenerator()
        #print(type(code_dict))
        #try:
        if type(code_dict)==type([]):
            code_dict = code_dict[0]
        dict_key = list(code_dict.keys())[-1]
        func = code_dict[dict_key]
        # print('=========',dict_key)
        # print(code_dict)
        # print(code_dict[dict_key])
        
        #print(local_namespace)

        unique_id = f"{seed['id']:04d}"
        random_suffix = ''.join(random.choices('abcdefghijklmnopqrstuvwxyz', k=5))
        qname = f"{testname}{unique_id}{random_suffix}.{base_domain}"
        global_qname = qname
        dummy_self.global_qname = qname  # Set as instance attribute

        exec(func, globals(), local_namespace)
        
        func_name = list(local_namespace.keys())[-1]
        func = local_namespace[func_name]
        func_kwargs =  code_dict[dict_key].split(func_name,1)[-1].split('->')[0]

        #print(func_kwargs)

        if 'self' in func_kwargs:
            bound_func = types.MethodType(func,dummy_self)
            if 'global_qname' in func_kwargs or 'qname' in func_kwargs:
                #bound_func = types.MethodType(func,dummy_self)
                packet = bound_func(global_qname)
            else:
                #bound_func = types.MethodType(func,dummy_self)
                packet = bound_func()
        else:

            obj = DNSPacketGenerator()
            obj.generate_packet = func 
            if 'global_qname' in func_kwargs or 'qname' in func_kwargs:
                packet = obj.generate_packet(global_qname)  
            else:
                packet = obj.generate_packet() 
        corpus.append({'unique_id':seed['id'],'description':seed['description'],'packet':packet})

   
    # except Exception as e:
    #     print(e)
    #     print(code_dict)
    #     #print(packet)
    #     #print(func_name)
    #     # print(dns.message.from_wire(packet))
    #     break


    #parser = RawDNSParser(packet)
    #print(parser.parse())
    return corpus


    #break
#generate_seeds('test')


if __name__ == "__main__":
    from dns_runner import DNSSecurityFuzzer

    target_servers = [
        {"name": "local-resolver", "address": "127.0.0.1", "port": 55001},
    ]

    for target in target_servers:
        config = {
            "timeout": 10,
            "use_tcp": False,
            "results_dir": f"results/{target['name']}",
            "max_workers": 10,
        }
        fuzzer = DNSSecurityFuzzer(config)
        corpus = generate_seeds(target["name"])
        results = fuzzer.run_parallel_hardcoded_tests(
            corpus, [target["address"]], target["port"], config["max_workers"]
        )
        fuzzer.save_results(results)
