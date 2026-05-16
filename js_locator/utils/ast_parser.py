"""
AST解析工具
用于解析JavaScript代码，提取函数和调用关系
"""

import re
import json
from typing import Dict, List, Set, Optional, Tuple
from dataclasses import dataclass, field

# 尝试使用esprima（Node.js），如果不可用则使用简单的正则解析
try:
    import subprocess
    HAS_ESPRIMA = True
except ImportError:
    HAS_ESPRIMA = False


@dataclass
class FunctionInfo:
    """函数信息"""
    name: str
    start_line: int
    end_line: int
    params: List[str] = field(default_factory=list)
    calls: List[str] = field(default_factory=list)  # 调用的函数
    is_async: bool = False
    code_snippet: str = ""
    
    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "params": self.params,
            "calls": self.calls,
            "is_async": self.is_async,
            "code_snippet": self.code_snippet[:200] + "..." if len(self.code_snippet) > 200 else self.code_snippet,
        }


class ASTParser:
    """JavaScript AST解析器"""
    
    def __init__(self):
        self.functions: Dict[str, FunctionInfo] = {}
        self.global_calls: Set[str] = set()
        
    def parse(self, code: str, filename: str = "unknown") -> Dict[str, FunctionInfo]:
        """
        解析JavaScript代码，提取所有函数
        
        Args:
            code: JavaScript代码
            filename: 文件名（用于调试）
            
        Returns:
            函数名 -> FunctionInfo 的字典
        """
        self.functions = {}
        self.global_calls = set()
        
        # 提取函数定义
        self._extract_function_definitions(code)
        
        # 提取函数调用
        self._extract_function_calls(code)
        
        # 关联函数调用
        self._link_function_calls()
        
        return self.functions
    
    def _extract_function_definitions(self, code: str):
        """提取函数定义"""
        lines = code.split('\n')
        
        # 函数声明: function name(...)
        func_decl_pattern = r'function\s+(\w+)\s*\('
        
        # 箭头函数: const name = (...) => 或者 var/let name = (...)
        arrow_func_pattern = r'(?:const|let|var)\s+(\w+)\s*=\s*(?:\([^)]*\)|[^=])\s*=>'
        
        # 方法定义: name(...) { 或者 "name"(...) {
        method_pattern = r'["\']?(\w+)["\']?\s*\([^)]*\)\s*\{'
        
        i = 0
        while i < len(lines):
            line = lines[i]
            
            # 跳过注释
            if line.strip().startswith('//') or line.strip().startswith('/*'):
                i += 1
                continue
            
            # 函数声明
            match = re.search(func_decl_pattern, line)
            if match:
                func_name = match.group(1)
                # 找到函数结束位置
                end_line = self._find_function_end(lines, i)
                # 提取参数
                params = self._extract_params(line)
                
                self.functions[func_name] = FunctionInfo(
                    name=func_name,
                    start_line=i + 1,
                    end_line=end_line,
                    params=params,
                    code_snippet='\n'.join(lines[i:min(end_line, i + 20)])
                )
            
            # 箭头函数
            match = re.search(arrow_func_pattern, line)
            if match:
                func_name = match.group(1)
                end_line = self._find_function_end(lines, i)
                params = self._extract_params(line)
                
                if func_name and func_name not in ['function']:
                    self.functions[func_name] = FunctionInfo(
                        name=func_name,
                        start_line=i + 1,
                        end_line=end_line,
                        params=params,
                        code_snippet='\n'.join(lines[i:min(end_line, i + 20)])
                    )
            
            # Class方法
            if 'class ' in code[:code.find('\n' * i if i < len(code) else 0) or len(code)]:
                match = re.search(method_pattern, line)
                if match and '{' in line:
                    func_name = match.group(1)
                    # 跳过constructor
                    if func_name not in ['if', 'else', 'for', 'while', 'switch', 'try', 'catch']:
                        end_line = self._find_function_end(lines, i)
                        self.functions[func_name] = FunctionInfo(
                            name=func_name,
                            start_line=i + 1,
                            end_line=end_line,
                            code_snippet='\n'.join(lines[i:min(end_line, i + 20)])
                        )
            
            i += 1
    
    def _find_function_end(self, lines: List[str], start: int) -> int:
        """找到函数的结束行"""
        brace_count = 0
        started = False
        
        for i in range(start, len(lines)):
            line = lines[i]
            for char in line:
                if char == '{':
                    brace_count += 1
                    started = True
                elif char == '}':
                    brace_count -= 1
            
            if started and brace_count == 0:
                return i + 1
        
        return start + 10  # 默认返回10行后
    
    def _extract_params(self, line: str) -> List[str]:
        """从函数签名中提取参数"""
        # 匹配 function name(params) 或 (params) =>
        match = re.search(r'\(([^)]*)\)', line)
        if match:
            params_str = match.group(1)
            return [p.strip() for p in params_str.split(',') if p.strip()]
        return []
    
    def _extract_function_calls(self, code: str):
        """提取所有函数调用"""
        lines = code.split('\n')
        
        # 匹配函数调用: funcName(...)
        call_pattern = r'(?:^|[^.\w])(\w+)\s*\('
        
        for i, line in enumerate(lines):
            # 跳过注释
            if '//' in line:
                line = line[:line.index('//')]
            
            matches = re.findall(call_pattern, line)
            for match in matches:
                # 排除关键字和已知非函数
                excluded = {'if', 'else', 'for', 'while', 'switch', 'case', 'try', 'catch', 
                           'return', 'throw', 'new', 'typeof', 'void', 'delete', 'in', 'of'}
                if match not in excluded:
                    self.global_calls.add(match)
    
    def _link_function_calls(self):
        """关联函数调用到函数定义"""
        for func_name, func_info in self.functions.items():
            # 简单检查：如果代码中调用了某个函数
            for called_func in self.global_calls:
                if called_func in func_info.code_snippet:
                    if called_func not in func_info.calls:
                        func_info.calls.append(called_func)


class CallGraphBuilder:
    """调用图构建器"""
    
    def __init__(self):
        self.nodes: Set[str] = set()
        self.edges: List[Tuple[str, str]] = []
        self.function_locations: Dict[str, Tuple[str, int]] = {}  # func -> (file, line)
    
    def add_function(self, func_name: str, filename: str, line: int):
        """添加函数节点"""
        full_name = f"{filename}::{func_name}"
        self.nodes.add(full_name)
        self.function_locations[func_name] = (filename, line)
    
    def add_call(self, caller: str, callee: str):
        """添加调用边"""
        self.edges.append((caller, callee))
    
    def find_path(self, start: str, end: str) -> Optional[List[str]]:
        """查找从start到end的调用路径"""
        if start == end:
            return [start]
        
        visited = set()
        path = [start]
        
        def dfs(current: str) -> Optional[List[str]]:
            if current in visited:
                return None
            visited.add(current)
            
            for caller, callee in self.edges:
                if caller == current:
                    if callee == end:
                        return path + [callee]
                    result = dfs(callee)
                    if result:
                        return result
            
            return None
        
        return dfs(start)
    
    def get_called_functions(self, func_name: str) -> Set[str]:
        """获取函数调用的所有函数"""
        called = set()
        to_check = [func_name]
        
        while to_check:
            current = to_check.pop()
            for caller, callee in self.edges:
                if caller == current and callee not in called:
                    called.add(callee)
                    to_check.append(callee)
        
        return called
    
    def get_callers(self, func_name: str) -> Set[str]:
        """获取调用该函数的所有函数"""
        callers = set()
        for caller, callee in self.edges:
            if callee == func_name:
                callers.add(caller)
        return callers


def parse_javascript(code: str, filename: str = "unknown") -> Dict[str, FunctionInfo]:
    """
    解析JavaScript代码的便捷函数
    """
    parser = ASTParser()
    return parser.parse(code, filename)
