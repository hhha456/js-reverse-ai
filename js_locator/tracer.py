"""
调用链追踪模块
追踪JavaScript函数调用关系，构建调用图
"""

import re
from typing import Dict, List, Set, Optional, Tuple
from dataclasses import dataclass, field
from collections import defaultdict

from .utils.ast_parser import FunctionInfo, CallGraphBuilder


@dataclass
class CallChain:
    """调用链"""
    path: List[str]
    depth: int
    is_encryption_related: bool = False
    
    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "depth": self.depth,
            "is_encryption_related": self.is_encryption_related,
        }


@dataclass 
class TracerResult:
    """追踪结果"""
    call_graph: CallGraphBuilder
    entry_functions: List[str] = field(default_factory=list)  # 入口函数（网络请求相关）
    encryption_functions: List[str] = field(default_factory=list)  # 加密相关函数
    chains_to_encryption: List[CallChain] = field(default_factory=list)  # 到加密函数的调用链
    
    def get_summary(self) -> dict:
        return {
            "total_nodes": len(self.call_graph.nodes),
            "total_edges": len(self.call_graph.edges),
            "entry_functions": self.entry_functions[:10],
            "encryption_functions": self.encryption_functions[:10],
            "chains_found": len(self.chains_to_encryption),
        }


class CallChainTracer:
    """
    调用链追踪器
    
    功能:
    1. 构建函数调用图
    2. 识别入口函数（被外部调用）
    3. 追踪到加密函数的调用路径
    """
    
    # 常见的入口点关键词（被外部/网络调用）
    ENTRY_KEYWORDS = [
        'onClick', 'onSubmit', 'onChange', 'handleClick', 'handleSubmit',
        'handleChange', 'onLoad', 'onReady', 'init', 'start', 'run',
        'login', 'auth', 'request', 'fetch', 'send', 'submit',
        'onReceive', 'onMessage', 'onResponse',
    ]
    
    # 加密相关函数名
    ENCRYPTION_KEYWORDS = [
        'encrypt', 'decrypt', 'cipher', 'sign', 'hash', 'md5', 'sha',
        'aes', 'rsa', 'crypto', 'encode', 'decode', 'signature',
        'getSign', 'makeSign', 'signRequest', 'generateSign',
    ]
    
    def __init__(self):
        self.call_graph = CallGraphBuilder()
        self.function_definitions: Dict[str, List[Tuple[str, FunctionInfo]]] = defaultdict(list)
    
    def add_file(self, filename: str, content: str):
        """
        添加文件进行分析
        
        Args:
            filename: 文件名
            content: 文件内容
        """
        from .utils.ast_parser import parse_javascript
        
        # 解析函数
        functions = parse_javascript(content, filename)
        
        # 记录函数定义
        for func_name, func_info in functions.items():
            self.function_definitions[func_name].append((filename, func_info))
            
            # 添加到调用图
            self.call_graph.add_function(func_name, filename, func_info.start_line)
            
            # 添加调用关系
            for called_func in func_info.calls:
                self.call_graph.add_call(func_name, called_func)
    
    def add_multiple_files(self, files: List[Tuple[str, str]]):
        """添加多个文件"""
        for filename, content in files:
            self.add_file(filename, content)
    
    def find_entry_functions(self) -> List[str]:
        """
        识别入口函数
        
        入口函数特征:
        1. 被外部调用（如window、document、事件等）
        2. 函数名包含entry关键字
        3. 可能是网络请求的起点
        """
        entry_funcs = []
        
        for func_name in self.function_definitions:
            # 函数名匹配入口关键词
            if any(kw.lower() in func_name.lower() for kw in self.ENTRY_KEYWORDS):
                entry_funcs.append(func_name)
        
        # 按出现频率排序
        entry_funcs.sort(
            key=lambda f: sum(1 for _, info in self.function_definitions[f] 
                            for call in info.calls),
            reverse=True
        )
        
        return entry_funcs
    
    def find_encryption_functions(self) -> List[str]:
        """识别加密相关函数"""
        encryption_funcs = []
        
        for func_name in self.function_definitions:
            if any(kw in func_name.lower() for kw in self.ENCRYPTION_KEYWORDS):
                encryption_funcs.append(func_name)
        
        return encryption_funcs
    
    def trace_chain(
        self, 
        start_func: str, 
        end_func: str,
        max_depth: int = 10
    ) -> Optional[CallChain]:
        """
        追踪从start_func到end_func的调用链
        
        Args:
            start_func: 起始函数
            end_func: 目标函数
            max_depth: 最大深度
            
        Returns:
            找到的调用链，None表示未找到
        """
        visited = set()
        path = []
        
        def dfs(current: str, depth: int) -> bool:
            if depth > max_depth:
                return False
            
            if current in visited:
                return False
            
            visited.add(current)
            path.append(current)
            
            if current == end_func:
                return True
            
            # 查找当前函数调用的函数
            for caller, callee in self.call_graph.edges:
                if caller == current:
                    if dfs(callee, depth + 1):
                        return True
            
            path.pop()
            return False
        
        if dfs(start_func, 0):
            is_enc = any(kw in end_func.lower() for kw in self.ENCRYPTION_KEYWORDS)
            return CallChain(path=path, depth=len(path), is_encryption_related=is_enc)
        
        return None
    
    def trace_to_encryption(
        self, 
        entry_func: str,
        max_depth: int = 10
    ) -> List[CallChain]:
        """
        追踪从入口函数到加密函数的调用链
        
        Args:
            entry_func: 入口函数
            max_depth: 最大深度
            
        Returns:
            所有找到的调用链
        """
        chains = []
        encryption_funcs = self.find_encryption_functions()
        
        for enc_func in encryption_funcs:
            chain = self.trace_chain(entry_func, enc_func, max_depth)
            if chain:
                chains.append(chain)
        
        return chains
    
    def find_all_chains_to_encryption(self, max_depth: int = 10) -> List[CallChain]:
        """
        找出所有入口函数到加密函数的调用链
        """
        all_chains = []
        entry_funcs = self.find_entry_functions()
        encryption_funcs = self.find_encryption_functions()
        
        for entry in entry_funcs[:20]:  # 限制入口函数数量
            for enc in encryption_funcs:
                chain = self.trace_chain(entry, enc, max_depth)
                if chain and chain not in all_chains:
                    all_chains.append(chain)
        
        # 按深度排序（最短的路径最有价值）
        all_chains.sort(key=lambda c: c.depth)
        
        return all_chains
    
    def analyze(self) -> TracerResult:
        """
        执行完整分析
        
        Returns:
            TracerResult对象
        """
        result = TracerResult(
            call_graph=self.call_graph,
            entry_functions=self.find_entry_functions(),
            encryption_functions=self.find_encryption_functions(),
        )
        
        # 追踪所有调用链
        result.chains_to_encryption = self.find_all_chains_to_encryption()
        
        return result
    
    def export_call_graph(self) -> str:
        """
        导出调用图为文本格式
        
        Returns:
            调用图文本
        """
        lines = [
            "# 函数调用图",
            "",
            f"总函数数: {len(self.function_definitions)}",
            f"总调用关系: {len(self.call_graph.edges)}",
            "",
            "## 入口函数",
            ""
        ]
        
        for func in self.find_entry_functions()[:10]:
            lines.append(f"- {func}")
        
        lines.extend([
            "",
            "## 加密相关函数",
            ""
        ])
        
        for func in self.find_encryption_functions()[:10]:
            lines.append(f"- {func}")
        
        lines.extend([
            "",
            "## 调用链",
            ""
        ])
        
        for chain in self.find_all_chains_to_encryption()[:20]:
            path_str = " → ".join(chain.path)
            lines.append(f"{'🔐' if chain.is_encryption_related else '📍'} [{chain.depth}] {path_str}")
        
        return '\n'.join(lines)


class NetworkCallTracer:
    """
    网络请求追踪器
    
    追踪从网络请求到数据处理的完整链路
    """
    
    # 网络相关API
    NETWORK_APIS = [
        'fetch', 'XMLHttpRequest', 'axios', 'request', 'http.request',
        'https.request', 'ajax', 'sendBeacon', 'WebSocket',
    ]
    
    # 数据处理相关
    DATA_APIS = [
        'JSON.parse', 'JSON.stringify', 'parse', 'stringify',
        'Response.json', 'response.json',
    ]
    
    def __init__(self):
        self.requests: List[Dict] = []
        self.response_handlers: Dict[str, List[str]] = defaultdict(list)
    
    def add_network_request(
        self,
        url: str,
        method: str,
        request_handler: Optional[str] = None,
        response_handler: Optional[str] = None
    ):
        """添加网络请求信息"""
        self.requests.append({
            'url': url,
            'method': method,
            'request_handler': request_handler,
            'response_handler': response_handler,
        })
        
        if response_handler:
            self.response_handlers[response_handler].append(url)
    
    def find_request_encryption_chain(
        self,
        files: List[Tuple[str, str]]
    ) -> Dict:
        """
        查找从请求到加密的调用链
        
        Returns:
            {
                'request_handlers': [...],
                'response_handlers': [...],
                'encryption_functions': [...],
                'possible_chains': [...]
            }
        """
        tracer = CallChainTracer()
        tracer.add_multiple_files(files)
        
        # 找网络请求处理函数
        request_handlers = []
        for filename, content in files:
            for api in self.NETWORK_APIS:
                if api in content:
                    # 尝试找到处理函数
                    pattern = rf'(?:const|let|var|async\s+function|function)\s+(\w+)[^{{]*\b{api}\b'
                    matches = re.findall(pattern, content)
                    request_handlers.extend(matches)
        
        # 找加密函数
        encryption_funcs = tracer.find_encryption_functions()
        
        # 追踪调用链
        chains = []
        for handler in request_handlers:
            for enc_func in encryption_funcs:
                chain = tracer.trace_chain(handler, enc_func)
                if chain:
                    chains.append({
                        'request_handler': handler,
                        'encryption_function': enc_func,
                        'chain': chain.to_dict(),
                    })
        
        return {
            'request_handlers': list(set(request_handlers)),
            'response_handlers': list(self.response_handlers.keys()),
            'encryption_functions': encryption_funcs,
            'possible_chains': chains,
        }


def trace_call_chain(files: List[Tuple[str, str]]) -> TracerResult:
    """
    追踪调用链的便捷函数
    """
    tracer = CallChainTracer()
    tracer.add_multiple_files(files)
    return tracer.analyze()
