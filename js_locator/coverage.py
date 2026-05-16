"""
代码覆盖率分析模块
通过浏览器Coverage API找出实际执行的代码
"""

import asyncio
import re
from typing import Dict, List, Set, Optional, Tuple
from dataclasses import dataclass, field
from dataclasses import dataclass
from enum import Enum

try:
    from playwright.async_api import async_playwright, Page, BrowserContext
    HAS_PLAYWRIGHT = True
except ImportError:
    HAS_PLAYWRIGHT = False


class EventType(Enum):
    """事件类型"""
    CLICK = "click"
    INPUT = "input"
    SUBMIT = "submit"
    CHANGE = "change"
    NETWORK = "network"
    XHR = "xhr"
    FETCH = "fetch"


@dataclass
class CoverageRange:
    """代码覆盖范围"""
    start_offset: int
    end_offset: int
    count: int  # 执行次数


@dataclass
class ExecutedCode:
    """已执行的代码"""
    url: str
    ranges: List[CoverageRange]
    total_bytes: int
    used_bytes: int
    
    @property
    def coverage_percent(self) -> float:
        if self.total_bytes == 0:
            return 0
        return (self.used_bytes / self.total_bytes) * 100
    
    def to_dict(self) -> dict:
        return {
            "url": self.url,
            "coverage_percent": round(self.coverage_percent, 2),
            "used_bytes": self.used_bytes,
            "total_bytes": self.total_bytes,
            "range_count": len(self.ranges),
        }


@dataclass
class CoverageResult:
    """覆盖率分析结果"""
    executed_codes: List[ExecutedCode] = field(default_factory=list)
    total_files: int = 0
    average_coverage: float = 0.0
    most_executed: List[ExecutedCode] = field(default_factory=list)
    
    def to_dict(self) -> dict:
        return {
            "total_files": self.total_files,
            "average_coverage": round(self.average_coverage, 2),
            "most_executed": [ec.to_dict() for ec in self.most_executed[:10]],
            "files": [ec.to_dict() for ec in self.executed_codes],
        }


@dataclass
class ExecutionPoint:
    """代码执行点"""
    function_name: str
    file_url: str
    line: int
    column: int
    call_stack: List[str] = field(default_factory=list)
    
    def to_dict(self) -> dict:
        return {
            "function": self.function_name,
            "file": self.file_url,
            "line": self.line,
            "column": self.column,
            "call_stack": self.call_stack[-5:],  # 只保留最后5层
        }


class CoverageAnalyzer:
    """
    代码覆盖率分析器
    
    通过浏览器自动化执行操作，追踪实际执行的代码
    """
    
    def __init__(self):
        self.execution_points: List[ExecutionPoint] = []
        self.coverage_data: Dict[str, List] = {}
    
    async def analyze_with_playwright(
        self,
        url: str,
        actions: List[Dict],
        wait_time: float = 1.0
    ) -> CoverageResult:
        """
        使用Playwright分析代码覆盖率
        
        Args:
            url: 目标URL
            actions: 要执行的操作列表
                [
                    {"type": "click", "selector": "#login-btn"},
                    {"type": "input", "selector": "#username", "value": "test"},
                    {"type": "submit", "selector": "form"},
                ]
            wait_time: 每次操作后等待时间(秒)
            
        Returns:
            CoverageResult对象
        """
        if not HAS_PLAYWRIGHT:
            raise ImportError("需要安装playwright: pip install playwright && playwright install")
        
        result = CoverageResult()
        
        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=True)
            context = await browser.new_context()
            page = await context.new_page()
            
            # 启用Coverage API
            await context.expose_function("__recordExecution", self._record_execution)
            
            # 注入执行记录脚本
            await page.add_init_script("""
                window.__executionLog = [];
                window.__callStack = [];
                
                // Hook函数调用
                const originalConsoleLog = console.log;
                console.log = function(...args) {
                    window.__executionLog.push({
                        type: 'console',
                        args: args.slice(0, 3).map(a => String(a).substring(0, 100)),
                        stack: new Error().stack
                    });
                    return originalConsoleLog.apply(console, args);
                };
            """)
            
            # 开启JS Coverage
            await context.start_tracking_coverage_for_url(url)
            
            # 访问页面
            await page.goto(url, wait_until="networkidle")
            await asyncio.sleep(wait_time)
            
            # 执行操作序列
            for action in actions:
                await self._execute_action(page, action)
                await asyncio.sleep(wait_time)
            
            # 获取Coverage数据
            js_coverage = await context.get_coverage_for_url(url)
            
            # 处理Coverage数据
            for entry in js_coverage:
                if entry.get('url'):
                    executed = ExecutedCode(
                        url=entry['url'],
                        ranges=[],
                        total_bytes=entry.get('totalBytes', 0),
                        used_bytes=entry.get('usedBytes', 0)
                    )
                    result.executed_codes.append(executed)
            
            await browser.close()
        
        # 计算统计数据
        result.total_files = len(result.executed_codes)
        if result.executed_codes:
            result.average_coverage = sum(ec.coverage_percent for ec in result.executed_codes) / len(result.executed_codes)
            result.most_executed = sorted(result.executed_codes, key=lambda x: x.used_bytes, reverse=True)
        
        return result
    
    async def _execute_action(self, page: Page, action: Dict):
        """执行单个操作"""
        action_type = action.get('type')
        
        if action_type == 'click':
            selector = action.get('selector')
            if selector:
                try:
                    await page.click(selector, timeout=5000)
                except:
                    pass
        
        elif action_type == 'input':
            selector = action.get('selector')
            value = action.get('value', '')
            if selector:
                try:
                    await page.fill(selector, value, timeout=5000)
                except:
                    pass
        
        elif action_type == 'submit':
            selector = action.get('selector')
            if selector:
                try:
                    await page.click(selector, timeout=5000)
                except:
                    try:
                        await page.evaluate(f'document.querySelector("{selector}").submit()')
                    except:
                        pass
        
        elif action_type == 'network':
            # 触发网络请求
            await page.evaluate(action.get('script', ''))
        
        elif action_type == 'custom':
            # 自定义脚本
            await page.evaluate(action.get('script', ''))
    
    def _record_execution(self, data: Dict):
        """记录执行点"""
        point = ExecutionPoint(
            function_name=data.get('function', 'unknown'),
            file_url=data.get('url', ''),
            line=data.get('line', 0),
            column=data.get('column', 0),
            call_stack=data.get('stack', [])
        )
        self.execution_points.append(point)


class LoginCoverageAnalyzer(CoverageAnalyzer):
    """
    专门用于分析登录流程的覆盖率
    """
    
    def __init__(self):
        super().__init__()
        self.username_selectors = ['#username', '#user', '#account', 'input[name="username"]', 'input[type="text"]']
        self.password_selectors = ['#password', '#pwd', '#pass', 'input[name="password"]', 'input[type="password"]']
        self.submit_selectors = ['#login', '#submit', '#signin', 'button[type="submit"]', '.login-btn']
    
    async def analyze_login(self, url: str, username: str, password: str) -> CoverageResult:
        """
        分析登录过程的代码覆盖
        
        Args:
            url: 登录页面URL
            username: 测试用户名
            password: 测试密码
            
        Returns:
            CoverageResult对象
        """
        # 自动构建登录操作序列
        actions = []
        
        # 1. 找到用户名输入框并输入
        for selector in self.username_selectors:
            actions.append({"type": "input", "selector": selector, "value": username})
            break
        
        # 2. 找到密码输入框并输入
        for selector in self.password_selectors:
            actions.append({"type": "input", "selector": selector, "value": password})
            break
        
        # 3. 点击提交按钮
        for selector in self.submit_selectors:
            actions.append({"type": "click", "selector": selector})
            break
        
        # 4. 等待网络请求完成
        actions.append({"type": "network", "script": ""})
        
        return await self.analyze_with_playwright(url, actions, wait_time=1.5)


def analyze_coverage_simple(
    js_files: List[Tuple[str, str]],
    target_keywords: List[str]
) -> Dict:
    """
    简单的覆盖率分析（不需要浏览器）
    
    通过静态分析找出包含目标关键字的代码段
    
    Args:
        js_files: [(filename, content), ...]
        target_keywords: 目标关键字列表
        
    Returns:
        分析结果
    """
    results = {}
    
    for filename, content in js_files:
        matches = []
        lines = content.split('\n')
        
        for i, line in enumerate(lines):
            for keyword in target_keywords:
                if keyword.lower() in line.lower():
                    # 获取上下文
                    context_start = max(0, i - 2)
                    context_end = min(len(lines), i + 3)
                    context = lines[context_start:context_end]
                    
                    matches.append({
                        'line': i + 1,
                        'keyword': keyword,
                        'content': line.strip(),
                        'context': '\n'.join(context)
                    })
        
        if matches:
            results[filename] = {
                'match_count': len(matches),
                'matches': matches,
                'coverage_suggestion': '可能需要动态执行来确认是否真正执行'
            }
    
    return results


def find_critical_functions(
    js_files: List[Tuple[str, str]],
    entry_point_patterns: List[str],
    encryption_keywords: List[str]
) -> List[Dict]:
    """
    找出关键函数（从入口到加密的路径上的函数）
    
    Args:
        js_files: JS文件列表
        entry_point_patterns: 入口点模式
        encryption_keywords: 加密关键字
        
    Returns:
        关键函数列表
    """
    from .tracer import CallChainTracer
    
    tracer = CallChainTracer()
    tracer.add_multiple_files(js_files)
    
    # 分析
    analysis = tracer.analyze()
    
    # 找出在调用链中的函数
    critical_funcs = []
    
    for chain in analysis.chains_to_encryption:
        for func in chain.path:
            critical_funcs.append({
                'function': func,
                'depth': chain.depth,
                'is_encryption': any(kw in func.lower() for kw in encryption_keywords),
                'chain': chain.path
            })
    
    # 去重
    seen = set()
    unique_funcs = []
    for func_info in critical_funcs:
        if func_info['function'] not in seen:
            seen.add(func_info['function'])
            unique_funcs.append(func_info)
    
    return sorted(unique_funcs, key=lambda x: x['depth'])
