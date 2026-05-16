"""
报告输出模块
生成结构化的分析报告
"""

import json
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field, asdict
from datetime import datetime
from pathlib import Path

try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.syntax import Syntax
    HAS_RICH = True
except ImportError:
    HAS_RICH = False


@dataclass
class AnalysisReport:
    """完整分析报告"""
    url: str
    timestamp: str
    summary: Dict[str, Any] = field(default_factory=dict)
    js_files: List[Dict] = field(default_factory=list)
    suspicious_files: List[Dict] = field(default_factory=list)
    call_chains: List[Dict] = field(default_factory=dict)
    critical_functions: List[Dict] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    
    def to_dict(self) -> dict:
        return asdict(self)
    
    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False)
    
    def save(self, filepath: str):
        """保存为JSON文件"""
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(self.to_json())
    
    def to_markdown(self) -> str:
        """转换为Markdown格式"""
        lines = [
            f"# JavaScript 逆向分析报告",
            "",
            f"**目标URL**: {self.url}",
            f"**分析时间**: {self.timestamp}",
            "",
            "---",
            "",
            "## 📊 概览",
            "",
            "| 指标 | 值 |",
            "|------|-----|",
        ]
        
        # 概览表格
        for key, value in self.summary.items():
            display_key = {
                "total_js_files": "JS文件总数",
                "total_size_kb": "总大小(KB)",
                "framework": "前端框架",
                "suspicious_file_count": "可疑文件数",
                "high_confidence_files": "高置信度文件",
                "call_chains_found": "发现调用链",
            }.get(key, key)
            lines.append(f"| {display_key} | {value} |")
        
        lines.extend([
            "",
            "---",
            "",
            "## 🔍 可疑文件排名",
            "",
        ])
        
        # 可疑文件表格
        if self.suspicious_files:
            lines.extend([
                "| 排名 | 文件名 | 评分 | 匹配数 | 可疑函数 |",
                "|------|--------|------|--------|---------|",
            ])
            
            for i, file_info in enumerate(self.suspicious_files, 1):
                funcs = ", ".join(file_info.get('suspicious_functions', [])[:3])
                lines.append(
                    f"| {i} | `{file_info['filename']}` | "
                    f"{file_info['score']} | {file_info['match_count']} | {funcs} |"
                )
        
        lines.extend([
            "",
            "---",
            "",
            "## 🔗 调用链追踪",
            "",
        ])
        
        # 调用链
        if self.call_chains:
            for chain in self.call_chains[:10]:
                marker = "🔐" if chain.get('is_encryption') else "📍"
                path_str = " → ".join(f"`{p}`" for p in chain.get('path', []))
                lines.append(f"{marker} 深度{chain['depth']}: {path_str}")
        else:
            lines.append("*未发现从入口到加密的调用链*")
        
        lines.extend([
            "",
            "---",
            "",
            "## 📋 关键函数",
            "",
        ])
        
        # 关键函数
        if self.critical_functions:
            entry_funcs = [f for f in self.critical_functions if f.get('type') == 'entry']
            enc_funcs = [f for f in self.critical_functions if f.get('type') == 'encryption']
            
            if entry_funcs:
                lines.append("### 入口函数")
                for func in entry_funcs[:10]:
                    lines.append(f"- `{func['name']}`")
                lines.append("")
            
            if enc_funcs:
                lines.append("### 加密相关函数")
                for func in enc_funcs[:10]:
                    lines.append(f"- `{func['name']}`")
                lines.append("")
        
        lines.extend([
            "",
            "---",
            "",
            "## 💡 建议",
            "",
        ])
        
        for rec in self.recommendations:
            lines.append(f"{rec}")
        
        lines.extend([
            "",
            "---",
            "",
            f"*报告生成时间: {self.timestamp}*",
        ])
        
        return '\n'.join(lines)
    
    def save_markdown(self, filepath: str):
        """保存为Markdown文件"""
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(self.to_markdown())


class Reporter:
    """
    报告生成器
    
    将分析结果整合为完整的报告
    """
    
    def __init__(self):
        self.console = Console() if HAS_RICH else None
        self.report = None
    
    def generate_report(
        self,
        url: str,
        collector_result,
        scan_results: List,
        tracer_result,
        coverage_result = None
    ) -> AnalysisReport:
        """
        生成完整分析报告
        
        Args:
            url: 目标URL
            collector_result: JS收集结果
            scan_results: 扫描结果列表
            tracer_result: 调用链追踪结果
            coverage_result: 覆盖率结果(可选)
            
        Returns:
            AnalysisReport对象
        """
        report = AnalysisReport(
            url=url,
            timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        )
        
        # 1. 汇总信息
        report.summary = {
            "total_js_files": len(collector_result.js_files) if collector_result else 0,
            "total_size_kb": collector_result.total_size / 1024 if collector_result else 0,
            "framework": collector_result.main_framework if collector_result else "Unknown",
            "suspicious_file_count": len(scan_results),
            "high_confidence_files": sum(1 for r in scan_results if r.score >= 50),
            "call_chains_found": len(tracer_result.chains_to_encryption) if tracer_result else 0,
        }
        
        # 2. JS文件列表
        if collector_result:
            report.js_files = [
                {
                    "filename": f.filename,
                    "url": f.url,
                    "size_kb": round(f.size / 1024, 2),
                    "lines": f.line_count,
                    "is_inline": f.is_inline,
                }
                for f in collector_result.js_files
                if not f.is_inline  # 排除内联脚本
            ]
        
        # 3. 可疑文件列表（按评分排序）
        report.suspicious_files = [r.to_dict() for r in scan_results[:10]]
        
        # 4. 调用链
        if tracer_result:
            report.call_chains = [
                {
                    "path": chain.path,
                    "depth": chain.depth,
                    "is_encryption": chain.is_encryption_related,
                }
                for chain in tracer_result.chains_to_encryption[:20]
            ]
            
            report.critical_functions = [
                {
                    "name": func,
                    "type": "entry" if func in tracer_result.entry_functions else "encryption",
                }
                for func in (tracer_result.entry_functions + tracer_result.encryption_functions)[:20]
            ]
        
        # 5. 建议
        report.recommendations = self._generate_recommendations(
            scan_results, tracer_result
        )
        
        self.report = report
        return report
    
    def _generate_recommendations(self, scan_results, tracer_result) -> List[str]:
        """生成分析建议"""
        recommendations = []
        
        if not scan_results:
            recommendations.append("⚠️ 未找到可疑文件，建议手动检查网络请求")
            return recommendations
        
        # 最高分的文件
        top_file = scan_results[0] if scan_results else None
        if top_file and top_file.score >= 70:
            recommendations.append(
                f"🔴 高置信度: 文件 '{top_file.filename}' 极可能包含加密逻辑 (评分: {top_file.score})"
            )
        elif top_file and top_file.score >= 50:
            recommendations.append(
                f"🟡 中等置信度: 文件 '{top_file.filename}' 可能包含加密逻辑 (评分: {top_file.score})"
            )
        
        # 可疑函数建议
        suspicious_funcs = []
        for result in scan_results[:3]:
            suspicious_funcs.extend(result.suspicious_functions[:3])
        
        if suspicious_funcs:
            recommendations.append(
                f"📌 重点关注函数: {', '.join(set(suspicious_funcs[:5]))}"
            )
        
        # 调用链建议
        if tracer_result and tracer_result.chains_to_encryption:
            recommendations.append(
                f"🔗 发现 {len(tracer_result.chains_to_encryption)} 条调用链，建议从入口函数开始追踪"
            )
        
        # 下一步建议
        recommendations.extend([
            "📋 建议下一步:",
            "   1. 使用浏览器DevTools断点调试",
            "   2. 在可疑函数处设置XHR断点",
            "   3. 尝试提取关键函数进行动态分析",
        ])
        
        return recommendations
    
    def to_markdown(self) -> str:
        """转换为Markdown格式"""
        if not self.report:
            return "No report generated yet."
        
        r = self.report
        lines = [
            f"# JavaScript 逆向分析报告",
            "",
            f"**目标URL**: {r.url}",
            f"**分析时间**: {r.timestamp}",
            "",
            "---",
            "",
            "## 📊 概览",
            "",
            "| 指标 | 值 |",
            "|------|-----|",
        ]
        
        # 概览表格
        for key, value in r.summary.items():
            display_key = {
                "total_js_files": "JS文件总数",
                "total_size_kb": "总大小(KB)",
                "framework": "前端框架",
                "suspicious_file_count": "可疑文件数",
                "high_confidence_files": "高置信度文件",
                "call_chains_found": "发现调用链",
            }.get(key, key)
            lines.append(f"| {display_key} | {value} |")
        
        lines.extend([
            "",
            "---",
            "",
            "## 🔍 可疑文件排名",
            "",
        ])
        
        # 可疑文件表格
        if r.suspicious_files:
            lines.extend([
                "| 排名 | 文件名 | 评分 | 匹配数 | 可疑函数 |",
                "|------|--------|------|--------|---------|",
            ])
            
            for i, file_info in enumerate(r.suspicious_files, 1):
                funcs = ", ".join(file_info.get('suspicious_functions', [])[:3])
                lines.append(
                    f"| {i} | `{file_info['filename']}` | "
                    f"{file_info['score']} | {file_info['match_count']} | {funcs} |"
                )
        
        lines.extend([
            "",
            "---",
            "",
            "## 🔗 调用链追踪",
            "",
        ])
        
        # 调用链
        if r.call_chains:
            for chain in r.call_chains[:10]:
                marker = "🔐" if chain.get('is_encryption') else "📍"
                path_str = " → ".join(f"`{p}`" for p in chain.get('path', []))
                lines.append(f"{marker} 深度{chain['depth']}: {path_str}")
        else:
            lines.append("*未发现从入口到加密的调用链*")
        
        lines.extend([
            "",
            "---",
            "",
            "## 📋 关键函数",
            "",
        ])
        
        # 关键函数
        if r.critical_functions:
            entry_funcs = [f for f in r.critical_functions if f.get('type') == 'entry']
            enc_funcs = [f for f in r.critical_functions if f.get('type') == 'encryption']
            
            if entry_funcs:
                lines.append("### 入口函数")
                for func in entry_funcs[:10]:
                    lines.append(f"- `{func['name']}`")
                lines.append("")
            
            if enc_funcs:
                lines.append("### 加密相关函数")
                for func in enc_funcs[:10]:
                    lines.append(f"- `{func['name']}`")
                lines.append("")
        
        lines.extend([
            "---",
            "",
            "## 💡 建议",
            "",
        ])
        
        for rec in r.recommendations:
            lines.append(f"{rec}")
        
        lines.extend([
            "",
            "---",
            "",
            f"*报告生成时间: {r.timestamp}*",
        ])
        
        return '\n'.join(lines)
    
    def print_summary(self):
        """在终端打印摘要"""
        if not self.report:
            return
        
        if not HAS_RICH:
            print(self.to_markdown())
            return
        
        r = self.report
        
        # 概览面板
        summary_text = "\n".join([
            f"目标URL: {r.url}",
            f"JS文件: {r.summary.get('total_js_files', 0)}",
            f"可疑文件: {r.summary.get('suspicious_file_count', 0)}",
            f"调用链: {r.summary.get('call_chains_found', 0)}",
        ])
        self.console.print(Panel(summary_text, title="📊 分析概览"))
        
        # 可疑文件表格
        if r.suspicious_files:
            table = Table(title="🔍 可疑文件排名")
            table.add_column("排名", style="cyan")
            table.add_column("文件", style="green")
            table.add_column("评分", style="yellow")
            table.add_column("匹配", style="magenta")
            
            for i, file_info in enumerate(r.suspicious_files[:5], 1):
                table.add_row(
                    str(i),
                    file_info['filename'][:40],
                    str(file_info['score']),
                    str(file_info['match_count'])
                )
            
            self.console.print(table)
        
        # 建议
        if r.recommendations:
            self.console.print(Panel(
                "\n".join(r.recommendations),
                title="💡 建议"
            ))


def generate_report(
    url: str,
    collector_result,
    scan_results: List,
    tracer_result,
    coverage_result = None
) -> AnalysisReport:
    """
    生成报告的便捷函数
    """
    reporter = Reporter()
    return reporter.generate_report(url, collector_result, scan_results, tracer_result, coverage_result)
