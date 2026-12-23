"""
DNS模糊测试主框架
整合PSM模型、种子生成器、数据包发送器和响应分析器
提供完整的自动化DNS安全测试解决方案
"""
import os
import sys
import json
import pickle
import argparse
import time
from typing import List, Dict, Any, Optional, Tuple
from datetime import datetime
import concurrent.futures
from pathlib import Path
import pandas as pd

# 导入自定义模块
from dns_psm import DNSProtocolSpecModel, ViolationType
from dns_seed_generator import DNSSeedGenerator
from dns_tester import DNSFuzzer, DNSTestResult, ResponseType


class DNSSecurityFuzzer:
    """DNS安全模糊测试主框架"""
    
    def __init__(self, config: Dict[str, Any]):
        self.config = config
        self.psm = DNSProtocolSpecModel()
        self.seed_generator = DNSSeedGenerator()
        self.results_dir = Path(config.get("results_dir", "./results"))
        self.results_dir.mkdir(parents=True, exist_ok=True)
        
        # 测试统计
        self.total_packets_tested = 0
        self.interesting_findings = 0
        self.security_issues_found = []
        
    def generate_test_corpus(self, corpus_size: int = None) -> List[Tuple[bytes, str]]:
        """生成测试语料库"""
        print("🔧 生成DNS畸形数据包测试语料库...")
        
        if corpus_size:
            # 生成指定数量的高严重性种子
            corpus = self.seed_generator.generate_high_severity_seeds(
                count_per_violation=max(1, corpus_size // len(self.psm.get_high_severity_violations()))
            )
            if len(corpus) < corpus_size:
                # 补充其他违规类型的种子
                additional = self.seed_generator.generate_comprehensive_corpus()
                corpus.extend(additional[:corpus_size - len(corpus)])
        else:
            # 生成全面的语料库
            corpus = self.seed_generator.generate_comprehensive_corpus()
        
        print(f"✅ 生成了 {len(corpus)} 个畸形DNS数据包")
        
        # 保存语料库
        # corpus_file = self.results_dir / "test_corpus.pkl"
        # with open(corpus_file, 'wb') as f:
        #     pickle.dump(corpus, f)
        
        # print(f"💾 语料库已保存到 {corpus_file}")
        return corpus
    
    def run_parallel_tests(self, corpus: List[Tuple[bytes, str]], 
                          target_servers: List[str], port: int = 53,
                          max_workers: int = 5) -> List[DNSTestResult]:
        """并行运行DNS测试"""
        print(f"🚀 开始并行测试，目标服务器: {', '.join(target_servers)}")
        print(f"📊 测试数据包: {len(corpus)} 个")
        print(f"🔄 并行工作线程: {max_workers} 个")
        
        all_results = []
        
        def test_single_packet(args):
            packet, description, server, port = args
            fuzzer = DNSFuzzer([server], timeout=self.config.get("timeout", 5.0))
            try:
                results = fuzzer.test_packet(packet, description, port,
                                           use_tcp=self.config.get("use_tcp", False))
                return results[0] if results else None
            except Exception as e:
                print(f"❌ 测试失败: {description} -> {server}: {e}")
                return None
        
        # 准备测试任务
        test_tasks = []
        for packet, description in corpus:
            for server in target_servers:
                test_tasks.append((packet, description, server, port))
        
        # 并行执行测试
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_task = {executor.submit(test_single_packet, task): task 
                             for task in test_tasks}
            
            completed = 0
            for future in concurrent.futures.as_completed(future_to_task):
                result = future.result()
                if result:
                    all_results.append(result)
                    if result.is_interesting:
                        self.interesting_findings += 1
                        print(f"🔍 发现有趣响应: {result.packet_description} -> "
                              f"{result.target_server} ({result.interest_reason})")
                
                completed += 1
                if completed % 50 == 0:
                    print(f"📈 进度: {completed}/{len(test_tasks)} "
                          f"({(completed/len(test_tasks)*100):.1f}%)")
        
        self.total_packets_tested = len(all_results)
        print(f"✅ 并行测试完成，共测试 {self.total_packets_tested} 个数据包")
        print(f"🎯 发现 {self.interesting_findings} 个有趣的响应")
        
        return all_results

    def run_parallel_hardcoded_tests(self, corpus: List[Tuple[bytes, str]], 
                          target_servers: List[str], port: int = 53,
                          max_workers: int = 5) -> List[DNSTestResult]:
        """并行运行DNS测试"""
        print(f"🚀 开始并行测试，目标服务器: {', '.join(target_servers)}")
        print(f"📊 测试数据包: {len(corpus)} 个")
        print(f"🔄 并行工作线程: {max_workers} 个")
        
        all_results = []
        
        def test_single_packet(args):
            packet, unique_id, description, server, port = args
            fuzzer = DNSFuzzer([server], timeout=self.config.get("timeout", 5.0))
            try:
                results = fuzzer.test_packet(packet, unique_id, description, port,
                                           use_tcp=self.config.get("use_tcp", False))
                return results[0] if results else None
            except Exception as e:
                print(f"❌ 测试失败: {description} -> {server}: {e}")
                return None
        
        # 准备测试任务
        test_tasks = []
        for packet in corpus:
            for server in target_servers:
                test_tasks.append((packet['packet'], packet['unique_id'], packet['description'], server, port))
        
        # 并行执行测试
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_task = {executor.submit(test_single_packet, task): task 
                             for task in test_tasks}
            
            completed = 0
            for future in concurrent.futures.as_completed(future_to_task):
                result = future.result()
                if result:
                    all_results.append(result)
                    # if result.is_interesting:
                    #     self.interesting_findings += 1
                    #     print(f"🔍 发现有趣响应: {result.packet_description} -> "
                    #           f"{result.target_server} ({result.interest_reason})")
                
                completed += 1
                if completed % 50 == 0:
                    print(f"📈 进度: {completed}/{len(test_tasks)} "
                          f"({(completed/len(test_tasks)*100):.1f}%)")
        
        self.total_packets_tested = len(all_results)
        print(f"✅ 并行测试完成，共测试 {self.total_packets_tested} 个数据包")
        print(f"🎯 发现 {self.interesting_findings} 个有趣的响应")
        
        return all_results
    
    def analyze_security_implications(self, results: List[DNSTestResult]) -> Dict[str, Any]:
        """分析安全影响"""
        print("🔒 分析安全影响...")
        
        security_analysis = {
            "critical_issues": [],
            "high_severity_issues": [],
            "medium_severity_issues": [],
            "information_disclosure": [],
            "dos_potential": [],
            "protocol_violations": []
        }
        
        for result in results:
            if not result.is_interesting:
                continue
            
            # 分析DoS潜力
            if result.response_type == ResponseType.TIMEOUT:
                security_analysis["dos_potential"].append({
                    "packet_description": result.packet_description,
                    "server": result.target_server,
                    "issue": "请求导致超时，可能存在DoS风险",
                    "severity": "high"
                })
            
            # 分析协议违规
            if result.rcode in [1, 2]:  # FORMERR, SERVFAIL
                security_analysis["protocol_violations"].append({
                    "packet_description": result.packet_description,
                    "server": result.target_server,
                    "rcode": result.rcode_name,
                    "issue": "服务器返回错误代码，表明检测到协议违规",
                    "severity": "medium"
                })
            
            # 分析异常响应时间
            if result.total_time and result.total_time > 3.0:
                security_analysis["high_severity_issues"].append({
                    "packet_description": result.packet_description,
                    "server": result.target_server,
                    "response_time": result.total_time,
                    "issue": "异常长的响应时间，可能导致资源耗尽",
                    "severity": "high"
                })
            
            # 分析格式错误响应
            if result.response_type == ResponseType.MALFORMED_RESPONSE:
                security_analysis["critical_issues"].append({
                    "packet_description": result.packet_description,
                    "server": result.target_server,
                    "error": result.error_message,
                    "issue": "服务器返回格式错误的响应，可能存在实现漏洞",
                    "severity": "critical"
                })
            
            # 分析语义错误
            if "语义错误" in result.interest_reason or "策略" in result.interest_reason:
                security_analysis["medium_severity_issues"].append({
                    "packet_description": result.packet_description,
                    "server": result.target_server,
                    "issue": result.interest_reason,
                    "severity": "medium"
                })
        
        # 统计各类问题数量
        total_issues = (len(security_analysis["critical_issues"]) + 
                       len(security_analysis["high_severity_issues"]) +
                       len(security_analysis["medium_severity_issues"]))
        
        security_analysis["summary"] = {
            "total_security_issues": total_issues,
            "critical_count": len(security_analysis["critical_issues"]),
            "high_severity_count": len(security_analysis["high_severity_issues"]),
            "medium_severity_count": len(security_analysis["medium_severity_issues"]),
            "dos_potential_count": len(security_analysis["dos_potential"]),
            "protocol_violations_count": len(security_analysis["protocol_violations"])
        }
        
        self.security_issues_found = security_analysis
        
        print(f"🔍 安全分析完成:")
        print(f"  💀 严重问题: {security_analysis['summary']['critical_count']} 个")
        print(f"  ⚠️  高危问题: {security_analysis['summary']['high_severity_count']} 个")
        print(f"  📋 中危问题: {security_analysis['summary']['medium_severity_count']} 个")
        print(f"  🚫 DoS潜力: {security_analysis['summary']['dos_potential_count']} 个")
        print(f"  📜 协议违规: {security_analysis['summary']['protocol_violations_count']} 个")
        
        return security_analysis
    
    def generate_comprehensive_report(self, results: List[DNSTestResult], 
                                    security_analysis: Dict[str, Any]) -> Dict[str, Any]:
        """生成综合测试报告"""
        print("📊 生成综合测试报告...")
        
        # 基础统计
        total_tests = len(results)
        interesting_tests = [r for r in results if r.is_interesting]
        
        # 按服务器分组统计
        server_stats = {}
        for result in results:
            server = result.target_server
            if server not in server_stats:
                server_stats[server] = {
                    "total": 0, "interesting": 0, "timeouts": 0, 
                    "errors": 0, "response_times": []
                }
            
            server_stats[server]["total"] += 1
            if result.is_interesting:
                server_stats[server]["interesting"] += 1
            if result.response_type == ResponseType.TIMEOUT:
                server_stats[server]["timeouts"] += 1
            if result.response_type == ResponseType.CONNECTION_ERROR:
                server_stats[server]["errors"] += 1
            if result.total_time:
                server_stats[server]["response_times"].append(result.total_time)
        
        # 计算平均响应时间
        for server, stats in server_stats.items():
            if stats["response_times"]:
                stats["avg_response_time"] = sum(stats["response_times"]) / len(stats["response_times"])
            else:
                stats["avg_response_time"] = 0
            del stats["response_times"]  # 删除原始数据以节省空间
        
        # RCODE分布
        rcode_distribution = {}
        for result in results:
            if result.rcode is not None:
                rcode_name = result.rcode_name or f"UNKNOWN({result.rcode})"
                rcode_distribution[rcode_name] = rcode_distribution.get(rcode_name, 0) + 1
        
        # 违规类型统计
        violation_stats = {}
        for result in interesting_tests:
            # 从描述中提取违规类型
            violation_type = result.packet_description.split(' (')[0]
            violation_stats[violation_type] = violation_stats.get(violation_type, 0) + 1
        
        report = {
            "test_summary": {
                "timestamp": datetime.now().isoformat(),
                "total_tests": total_tests,
                "total_servers": len(server_stats),
                "interesting_findings": len(interesting_tests),
                "interest_rate": (len(interesting_tests) / max(total_tests, 1)) * 100,
                "test_duration": "未记录",  # 可以在后续版本中添加
                "configuration": self.config
            },
            "server_analysis": server_stats,
            "rcode_distribution": rcode_distribution,
            "violation_statistics": violation_stats,
            "security_analysis": security_analysis,
            "top_interesting_findings": [
                {
                    "packet_description": r.packet_description,
                    "server": r.target_server,
                    "interest_reason": r.interest_reason,
                    "rcode": r.rcode_name,
                    "response_time": r.total_time,
                    "security_implications": r.security_implications
                }
                for r in sorted(interesting_tests, 
                              key=lambda x: len(x.security_implications), 
                              reverse=True)[:20]
            ],
            "recommendations": self._generate_recommendations(security_analysis)
        }
        
        return report
    
    def _generate_recommendations(self, security_analysis: Dict[str, Any]) -> List[str]:
        """生成安全建议"""
        recommendations = []
        
        if security_analysis["summary"]["critical_count"] > 0:
            recommendations.append("🚨 发现严重安全问题，建议立即修复DNS服务器实现")
            recommendations.append("🔍 对返回格式错误响应的服务器进行深入分析")
        
        if security_analysis["summary"]["dos_potential_count"] > 0:
            recommendations.append("⚠️ 发现DoS攻击潜力，建议实施速率限制和超时控制")
            recommendations.append("📊 监控服务器资源使用情况，防止资源耗尽攻击")
        
        if security_analysis["summary"]["protocol_violations_count"] > 5:
            recommendations.append("📜 大量协议违规被检测，建议审查DNS实现的输入验证")
            recommendations.append("🛡️ 加强对恶意DNS请求的过滤和检测")
        
        if security_analysis["summary"]["high_severity_count"] > 0:
            recommendations.append("⏱️ 发现异常响应时间，建议优化DNS查询处理性能")
            recommendations.append("🔧 考虑实施请求复杂度限制和超时机制")
        
        recommendations.extend([
            "🔒 定期使用本工具进行DNS安全评估",
            "📝 建立DNS安全监控和日志记录机制",
            "🚀 考虑部署DNS防火墙和入侵检测系统"
        ])
        
        return recommendations
    
    def save_results(self, results: List[DNSTestResult]):
        """保存测试结果和报告"""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        
        # 保存详细结果
        # results_file = self.results_dir / f"dns_test_results_{timestamp}.pkl"
        # with open(results_file, 'wb') as f:
        #     pickle.dump(results, f)
        dnsname = self.results_dir.name
        results_file = self.results_dir / f"{dnsname}_test_results_{timestamp}.csv"
        pd.DataFrame(results).to_csv(results_file, index=False,encoding='utf-8')
        
        # 保存JSON报告
        # report_file = self.results_dir / f"dns_security_report_{timestamp}.json"
        # with open(report_file, 'w', encoding='utf-8') as f:
        #     json.dump(report, f, indent=2, ensure_ascii=False, default=str)
        
        # 保存简化的CSV报告
        # csv_file = self.results_dir / f"dns_findings_{timestamp}.csv"
        # self._save_csv_report(results, csv_file)
        
        print(f"💾 测试结果已保存:")
        print(f"  📋 详细结果: {results_file}")
        #print(f"  📊 安全报告: {report_file}")
        #print(f"  📈 CSV摘要: {csv_file}")
    
    def _save_csv_report(self, results: List[DNSTestResult], csv_file: Path):
        """保存CSV格式的简化报告"""
        import csv
        
        interesting_results = [r for r in results if r.is_interesting]
        
        with open(csv_file, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            writer.writerow([
                "Packet Description", "Target Server", "Protocol", "RCODE", 
                "Response Time", "Interest Reason", "Security Implications"
            ])
            
            for result in interesting_results:
                writer.writerow([
                    result.packet_description,
                    result.target_server,
                    result.protocol,
                    result.rcode_name or "N/A",
                    f"{result.total_time:.3f}" if result.total_time else "N/A",
                    result.interest_reason,
                    "; ".join(result.security_implications)
                ])
    
    def run_full_test_suite(self, target_servers: List[str], port: int = 53,
                           corpus_size: Optional[int] = None,
                           max_workers: int = 5) -> Dict[str, Any]:
        """运行完整的测试套件"""
        print("🎯 开始DNS安全模糊测试")
        print("=" * 60)
        
        start_time = time.time()
        
        # 1. 生成测试语料库
        corpus = self.generate_test_corpus(corpus_size)
        
        # 2. 并行运行测试
        results = self.run_parallel_tests(corpus, target_servers, port, max_workers)
        
        # 3. 分析安全影响
        # security_analysis = self.analyze_security_implications(results)
        
        # # 4. 生成综合报告
        # report = self.generate_comprehensive_report(results, security_analysis)
        
        # 5. 保存结果
        self.save_results(results)
        
        end_time = time.time()
        test_duration = end_time - start_time
        
        print("=" * 60)
        print("🎉 DNS安全模糊测试完成!")
        print(f"⏱️  总耗时: {test_duration:.2f} 秒")
        print(f"📊 测试统计:")
        print(f"  📦 总数据包: {len(results)}")
        print(f"  🎯 有趣发现: {len([r for r in results if r.is_interesting])}")
        #print(f"  🔒 安全问题: {security_analysis['summary']['total_security_issues']}")
        
        #return report

    def run_full_hardcoded_suite(self, target_servers: List[str], port: int = 53,
                           corpus_size: Optional[int] = None,
                           max_workers: int = 5) -> Dict[str, Any]:
        """运行完整的测试套件"""
        print("🎯 开始DNS安全模糊测试")
        print("=" * 60)
        
        start_time = time.time()
        from hardcoded_vector_generator import VectorPacketGeneratorMain
        # 1. 生成测试语料库
        
        generator = VectorPacketGeneratorMain()
        generator.generate_all()
        corpus = generator.packets
        
        # 2. 并行运行测试
        results = self.run_parallel_hardcoded_tests(corpus, target_servers, port, max_workers)
        
        # 3. 分析安全影响
        # security_analysis = self.analyze_security_implications(results)
        
        # # 4. 生成综合报告
        # report = self.generate_comprehensive_report(results, security_analysis)
        
        # 5. 保存结果
        self.save_results(results)
        
        end_time = time.time()
        test_duration = end_time - start_time
        
        print("=" * 60)
        print("🎉 DNS安全模糊测试完成!")
        print(f"⏱️  总耗时: {test_duration:.2f} 秒")
        print(f"📊 测试统计:")
        print(f"  📦 总数据包: {len(results)}")
        print(f"  🎯 有趣发现: {len([r for r in results if r.is_interesting])}")
        #print(f"  🔒 安全问题: {security_analysis['summary']['total_security_issues']}")
        
        #return report

    def run_full_universal_suite(self, target_servers: List[str], port: int = 53,
                           corpus_size: Optional[int] = None,
                           max_workers: int = 5) -> Dict[str, Any]:
        """运行完整的测试套件"""
        print("🎯 开始DNS安全模糊测试")
        print("=" * 60)
        
        start_time = time.time()
        from universal_dns_vector_generator import UniversalDNSVectorGenerator
        # 1. 生成测试语料库
        
        generator = UniversalDNSVectorGenerator()
        generator.load_vectors_from_csv('all_fuzzing_claude_vectors.csv')

        corpus = generator.generate_all_packets(str(self.results_dir)[15:].split('_')[0])
        
        # 2. 并行运行测试
        results = self.run_parallel_hardcoded_tests(corpus, target_servers, port, max_workers)
        
        # 3. 分析安全影响
        # security_analysis = self.analyze_security_implications(results)
        
        # # 4. 生成综合报告
        # report = self.generate_comprehensive_report(results, security_analysis)
        
        # 5. 保存结果
        self.save_results(results)
        
        end_time = time.time()
        test_duration = end_time - start_time
        
        print("=" * 60)
        print("🎉 DNS安全模糊测试完成!")
        print(f"⏱️  总耗时: {test_duration:.2f} 秒")
        print(f"📊 测试统计:")
        print(f"  📦 总数据包: {len(results)}")
        # print(f"  🎯 有趣发现: {len([r for r in results if r.is_interesting])}")
        # print(f"  🔒 安全问题: {security_analysis['summary']['total_security_issues']}")
        
        #return report

def main():
    """主函数"""
    parser = argparse.ArgumentParser(description="DNS查询测试工具")
    parser.add_argument("--servers", nargs="+", default=["127.0.0.1", "127.0.0.1"],
                       help="目标DNS服务器列表")
    parser.add_argument("--corpus-size", type=int, help="限制测试语料库大小")
    parser.add_argument("--timeout", type=float, default=5.0, help="网络超时时间")
    parser.add_argument("--workers", type=int, default=5, help="并行工作线程数")
    parser.add_argument("--tcp", action="store_true", help="使用TCP协议")
    parser.add_argument("--results-dir", default="./results", help="结果保存目录")
    
    args = parser.parse_args()
    
    # 配置
    config = {
        "timeout": args.timeout,
        "use_tcp": args.tcp,
        "results_dir": args.results_dir,
        "max_workers": args.workers
    }
    
    # 创建测试框架
    fuzzer = DNSSecurityFuzzer(config)
    
    # 运行测试
    try:
        report = fuzzer.run_full_test_suite(
            target_servers=args.servers,
            port=args.port,
            corpus_size=args.corpus_size,
            max_workers=args.workers
        )
        
        print("\n🏆 测试成功完成!")
        return 0
        
    except KeyboardInterrupt:
        print("\n⚠️ 用户中断测试")
        return 1
    except Exception as e:
        print(f"\n❌ 测试过程中出现错误: {e}")
        import traceback
        traceback.print_exc()
        return 1


# if __name__ == "__main__":
#     sys.exit(main())
