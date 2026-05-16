"""
关键字扫描模块
扫描JS代码中的加密相关关键字和模式
"""

import re
from typing import Dict, List, Set, Optional
from dataclasses import dataclass, field
from pathlib import Path

from .utils.keywords import (
    get_all_keywords, get_all_func_names, is_likely_encryption_file,
    CRYPTO_OBJECTS, ENCRYPTION_FUNC_NAMES, PATTERN_INDICATORS,
    SYMMETRIC_KEYWORDS, ASYMMETRIC_KEYWORDS, HASH_KEYWORDS,
    HMAC_KEYWORDS, ENCODING_KEYWORDS, SIGNATURE_KEYWORDS
)
from .utils.ast_parser import FunctionInfo, parse_javascript


@dataclass
class KeywordMatch:
    """关键字匹配结果"""
    keyword: str
    category: str
    line_number: int
    line_content: str
    context: str = ""  # 前后几行的上下文
    
    def to_dict(self) -> dict:
        return {
            "keyword": self.keyword,
            "category": self.category,
            "line": self.line_number,
            "content": self.line_content.strip(),
            "context": self.context,
        }


@dataclass
class ScanResult:
    """扫描结果"""
    filename: str
    is_encryption_likely: bool
    matches: List[KeywordMatch] = field(default_factory=list)
    functions: Dict[str, FunctionInfo] = field(default_factory=dict)
    suspicious_functions: List[str] = field(default_factory=list)
    score: float = 0.0  # 加密可能性评分 0-100
    
    def to_dict(self) -> dict:
        return {
            "filename": self.filename,
            "is_encryption_likely": self.is_encryption_likely,
            "match_count": len(self.matches),
            "matches_by_category": self._group_by_category(),
            "suspicious_functions": self.suspicious_functions,
            "score": round(self.score, 2),
            "top_matches": [m.to_dict() for m in self.matches[:10]],
        }
    
    def _group_by_category(self) -> Dict[str, int]:
        categories = {}
        for match in self.matches:
            categories[match.category] = categories.get(match.category, 0) + 1
        return categories


class KeywordScanner:
    """
    关键字扫描器
    
    功能:
    1. 扫描加密相关关键字
    2. 提取函数定义
    3. 识别可疑函数
    4. 计算加密可能性评分
    """
    
    # 各分类的权重
    CATEGORY_WEIGHTS = {
        "symmetric": 25,
        "asymmetric": 25,
        "hash": 15,
        "hmac": 20,
        "encoding": 10,
        "signature": 20,
        "function_name": 30,
        "pattern": 10,
    }
    
    def __init__(self):
        self.keywords = get_all_keywords()
        self.func_names = get_all_func_names()
        self.results: List[ScanResult] = []
    
    def scan_file(self, content: str, filename: str = "unknown") -> ScanResult:
        """
        扫描单个JS文件
        
        Args:
            content: JS文件内容
            filename: 文件名
            
        Returns:
            ScanResult对象
        """
        result = ScanResult(
            filename=filename,
            is_encryption_likely=is_likely_encryption_file(filename)
        )
        
        lines = content.split('\n')
        
        # 1. 扫描关键字
        for category, patterns in self.keywords.items():
            for pattern in patterns:
                for i, line in enumerate(lines):
                    # 跳过注释
                    if self._is_comment(line, i, lines):
                        continue
                    
                    # 检查关键字是否在代码中
                    if self._contains_keyword(line, pattern):
                        context = self._get_context(lines, i)
                        match = KeywordMatch(
                            keyword=pattern,
                            category=category,
                            line_number=i + 1,
                            line_content=line,
                            context=context
                        )
                        result.matches.append(match)
        
        # 2. 扫描可疑函数名
        for func_name in self.func_names:
            for i, line in enumerate(lines):
                if self._is_comment(line, i, lines):
                    continue
                
                # 匹配函数定义或调用
                if re.search(rf'\b{func_name}\b\s*[\(=]', line):
                    match = KeywordMatch(
                        keyword=func_name,
                        category="function_name",
                        line_number=i + 1,
                        line_content=line,
                        context=self._get_context(lines, i)
                    )
                    result.matches.append(match)
        
        # 3. 扫描模式指示器
        for pattern in PATTERN_INDICATORS:
            for i, line in enumerate(lines):
                if self._is_comment(line, i, lines):
                    continue
                    
                if re.search(rf'["\'].*{pattern}.*["\']', line, re.IGNORECASE):
                    match = KeywordMatch(
                        keyword=pattern,
                        category="pattern",
                        line_number=i + 1,
                        line_content=line,
                        context=self._get_context(lines, i)
                    )
                    result.matches.append(match)
        
        # 4. 解析AST提取函数
        result.functions = parse_javascript(content, filename)
        
        # 5. 识别可疑函数（包含加密关键字的函数）
        result.suspicious_functions = self._find_suspicious_functions(
            content, result.functions
        )
        
        # 6. 计算评分
        result.score = self._calculate_score(result)
        
        return result
    
    def scan_multiple(self, files: List[tuple]) -> List[ScanResult]:
        """
        扫描多个JS文件
        
        Args:
            files: [(filename, content), ...] 列表
            
        Returns:
            扫描结果列表，按评分排序
        """
        self.results = []
        
        for filename, content in files:
            result = self.scan_file(content, filename)
            self.results.append(result)
        
        # 按评分排序
        self.results.sort(key=lambda x: x.score, reverse=True)
        
        return self.results
    
    def _is_comment(self, line: str, line_idx: int, lines: List[str]) -> bool:
        """检查是否是注释行"""
        stripped = line.strip()
        
        # 单行注释
        if stripped.startswith('//'):
            return True
        
        # 多行注释开始/结束
        if stripped.startswith('/*') or stripped.startswith('*'):
            return True
        if stripped.endswith('*/'):
            return True
        
        # 行内注释
        comment_pos = line.find('//')
        if comment_pos > 0:
            # 检查//是否在字符串内
            before_comment = line[:comment_pos]
            if before_comment.count("'") % 2 == 0 and before_comment.count('"') % 2 == 0:
                return True
        
        return False
    
    def _contains_keyword(self, line: str, keyword: str) -> bool:
        """检查行中是否包含关键字"""
        # 不区分大小写匹配
        pattern = rf'\b{re.escape(keyword)}\b'
        return bool(re.search(pattern, line, re.IGNORECASE))
    
    def _get_context(self, lines: List[str], line_idx: int, radius: int = 2) -> str:
        """获取上下文（前后几行）"""
        start = max(0, line_idx - radius)
        end = min(len(lines), line_idx + radius + 1)
        context_lines = lines[start:end]
        
        # 标记当前行
        result = []
        for i, ctx_line in enumerate(context_lines):
            marker = ">>> " if (start + i) == line_idx else "    "
            result.append(f"{marker}{ctx_line}")
        
        return '\n'.join(result)
    
    def _find_suspicious_functions(
        self, 
        content: str, 
        functions: Dict[str, FunctionInfo]
    ) -> List[str]:
        """找出可能包含加密逻辑的函数"""
        suspicious = []
        
        # 收集所有加密关键字
        all_keywords = []
        for category_patterns in self.keywords.values():
            all_keywords.extend(category_patterns)
        all_keywords.extend(self.func_names)
        
        # 检查每个函数
        for func_name, func_info in functions.items():
            func_code = func_info.code_snippet.lower()
            
            # 计算匹配的关键字数
            match_count = sum(1 for kw in all_keywords 
                            if kw.lower() in func_code)
            
            # 如果函数包含多个加密关键字，标记为可疑
            if match_count >= 2:
                suspicious.append(func_name)
            elif match_count == 1 and any(kw in func_info.name.lower() 
                                         for kw in self.func_names):
                suspicious.append(func_name)
        
        return suspicious
    
    def _calculate_score(self, result: ScanResult) -> float:
        """计算加密可能性评分"""
        score = 0.0
        
        # 按分类统计
        category_counts = {}
        for match in result.matches:
            category_counts[match.category] = category_counts.get(match.category, 0) + 1
        
        # 加权计算
        for category, count in category_counts.items():
            weight = self.CATEGORY_WEIGHTS.get(category, 10)
            score += weight * min(count, 5)  # 每类最多计算5次
        
        # 可疑函数加分
        score += len(result.suspicious_functions) * 15
        
        # 文件名加分
        if result.is_encryption_likely:
            score += 20
        
        # 去重（同一个关键字出现多次只计算一次）
        unique_keywords = set(m.keyword.lower() for m in result.matches)
        score += len(unique_keywords) * 5
        
        # 归一化到0-100
        return min(score, 100)
    
    def get_top_suspicious(self, n: int = 10) -> List[ScanResult]:
        """获取最可疑的N个文件"""
        return self.results[:n]
    
    def export_report(self) -> str:
        """导出扫描报告"""
        lines = [
            "# JavaScript 加密代码扫描报告",
            "",
            f"扫描文件数: {len(self.results)}",
            "",
            "## 最可疑的文件",
            ""
        ]
        
        for i, result in enumerate(self.results[:10], 1):
            lines.append(f"### {i}. {result.filename}")
            lines.append(f"- 评分: {result.score}/100")
            lines.append(f"- 匹配数: {len(result.matches)}")
            lines.append(f"- 可疑函数: {', '.join(result.suspicious_functions[:5]) or '无'}")
            lines.append("")
        
        return '\n'.join(lines)


def scan_javascript(content: str, filename: str = "unknown") -> ScanResult:
    """
    扫描JS代码的便捷函数
    """
    scanner = KeywordScanner()
    return scanner.scan_file(content, filename)
