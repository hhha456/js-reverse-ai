"""
JS收集器模块
使用Playwright自动化收集网页加载的所有JS文件
"""

import re
import asyncio
from typing import List, Dict, Optional, Set
from dataclasses import dataclass, field
from pathlib import Path
import httpx

try:
    from playwright.async_api import async_playwright, Page, BrowserContext
    HAS_PLAYWRIGHT = True
except ImportError:
    HAS_PLAYWRIGHT = False


@dataclass
class JSFile:
    """JavaScript文件信息"""
    url: str
    filename: str
    content: str = ""
    size: int = 0
    is_inline: bool = False
    line_count: int = 0
    
    def to_dict(self) -> dict:
        return {
            "url": self.url,
            "filename": self.filename,
            "size": self.size,
            "is_inline": self.is_inline,
            "line_count": self.line_count,
            "content_preview": self.content[:200] + "..." if len(self.content) > 200 else self.content,
        }


@dataclass
class CollectResult:
    """收集结果"""
    js_files: List[JSFile] = field(default_factory=list)
    main_framework: Optional[str] = None
    total_size: int = 0
    total_lines: int = 0
    
    def get_summary(self) -> dict:
        return {
            "total_files": len(self.js_files),
            "inline_scripts": sum(1 for f in self.js_files if f.is_inline),
            "external_files": sum(1 for f in self.js_files if not f.is_inline),
            "total_size_kb": self.total_size / 1024,
            "total_lines": self.total_lines,
            "main_framework": self.main_framework,
        }


class JSCollector:
    """
    JavaScript文件收集器
    
    支持:
    1. Playwright自动化收集（完整但需要安装浏览器）
    2. 直接下载收集（快速但可能遗漏动态加载的JS）
    """
    
    def __init__(self):
        self.collected_js: List[JSFile] = []
        self.collected_urls: Set[str] = set()
    
    async def collect_with_playwright(
        self, 
        url: str, 
        intercept_js: bool = True,
        wait_for_network_idle: bool = True,
        timeout: int = 30000
    ) -> CollectResult:
        """
        使用Playwright收集JS文件
        
        Args:
            url: 目标URL
            intercept_js: 是否拦截JS响应
            wait_for_network_idle: 等待网络空闲
            timeout: 超时时间(ms)
            
        Returns:
            CollectResult对象
        """
        if not HAS_PLAYWRIGHT:
            raise ImportError("需要安装playwright: pip install playwright && playwright install")
        
        result = CollectResult()
        
        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=True)
            context = await browser.new_context()
            page = await context.new_page()
            
            # JS拦截处理器
            async def handle_route(route):
                request = route.request
                if '.js' in request.url or 'javascript' in request.resource_type:
                    # 记录URL
                    if request.url not in self.collected_urls:
                        self.collected_urls.add(request.url)
                        
                        # 尝试获取响应
                        try:
                            response = await route.fetch()
                            content = await response.text()
                            
                            js_file = JSFile(
                                url=request.url,
                                filename=self._extract_filename(request.url),
                                content=content,
                                size=len(content),
                                line_count=len(content.split('\n'))
                            )
                            self.collected_js.append(js_file)
                        except:
                            pass
                
                await route.continue_()
            
            # 设置拦截
            if intercept_js:
                await context.route("**/*.js", handle_route)
                await context.route("**/chunk*", handle_route)
            
            # 访问页面
            await page.goto(url, timeout=timeout, wait_until="networkidle" if wait_for_network_idle else "domcontentloaded")
            
            # 等待额外时间确保所有JS加载
            await asyncio.sleep(2)
            
            # 收集内联脚本
            inline_scripts = await page.evaluate("""
                () => {
                    const scripts = document.querySelectorAll('script');
                    return Array.from(scripts).map(s => ({
                        src: s.src || 'inline',
                        content: s.innerHTML.substring(0, 10000) // 限制长度
                    })).filter(s => s.content);
                }
            """)
            
            for i, script in enumerate(inline_scripts):
                if script['content']:
                    js_file = JSFile(
                        url=f"inline_script_{i}",
                        filename=f"inline_{i}.js",
                        content=script['content'],
                        size=len(script['content']),
                        line_count=len(script['content'].split('\n')),
                        is_inline=True
                    )
                    self.collected_js.append(js_file)
            
            # 检测主框架
            result.main_framework = self._detect_framework()
            
            await browser.close()
        
        result.js_files = self.collected_js
        result.total_size = sum(f.size for f in self.collected_js)
        result.total_lines = sum(f.line_count for f in self.collected_js)
        
        return result
    
    def collect_direct(self, url: str) -> CollectResult:
        """
        直接下载收集JS文件（不依赖浏览器）
        
        Args:
            url: 目标URL
            
        Returns:
            CollectResult对象
        """
        result = CollectResult()
        
        with httpx.Client(timeout=30) as client:
            # 获取主页面HTML
            response = client.get(url)
            html = response.text
            
            # 提取JS文件URL
            js_urls = self._extract_js_urls(html, url)
            
            # 下载每个JS文件
            for js_url in js_urls:
                if js_url not in self.collected_urls:
                    self.collected_urls.add(js_url)
                    
                    try:
                        js_response = client.get(js_url)
                        content = js_response.text
                        
                        js_file = JSFile(
                            url=js_url,
                            filename=self._extract_filename(js_url),
                            content=content,
                            size=len(content),
                            line_count=len(content.split('\n'))
                        )
                        self.collected_js.append(js_file)
                    except Exception as e:
                        print(f"下载失败 {js_url}: {e}")
        
        result.js_files = self.collected_js
        result.total_size = sum(f.size for f in self.collected_js)
        result.total_lines = sum(f.line_count for f in self.collected_js)
        
        return result
    
    def _extract_js_urls(self, html: str, base_url: str) -> List[str]:
        """从HTML中提取JS文件URL"""
        js_urls = []
        
        # <script src="...">
        pattern = r'<script[^>]+src=["\']([^"\']+)["\']'
        matches = re.findall(pattern, html)
        
        for url in matches:
            if '.js' in url or '/js/' in url or '/scripts/' in url:
                # 处理相对URL
                if url.startswith('//'):
                    url = 'https:' + url
                elif url.startswith('/'):
                    from urllib.parse import urlparse
                    parsed = urlparse(base_url)
                    url = f"{parsed.scheme}://{parsed.netloc}{url}"
                elif not url.startswith('http'):
                    url = base_url.rstrip('/') + '/' + url.lstrip('/')
                
                js_urls.append(url)
        
        return js_urls
    
    def _extract_filename(self, url: str) -> str:
        """从URL提取文件名"""
        from urllib.parse import urlparse, unquote
        parsed = urlparse(url)
        path = unquote(parsed.path)
        
        if path.endswith('.js'):
            return path.split('/')[-1]
        elif '/chunk' in path:
            return path.split('/')[-1] + '.js'
        else:
            return f"{hash(url)}.js"
    
    def _detect_framework(self) -> Optional[str]:
        """检测主框架"""
        for js_file in self.collected_js:
            content = js_file.content[:1000]  # 只检查前面部分
            if 'react' in content.lower():
                return 'React'
            elif 'vue' in content.lower() and 'Vue' in content:
                return 'Vue'
            elif 'angular' in content.lower():
                return 'Angular'
            elif 'webpack' in content.lower():
                return 'Webpack'
        return None
    
    def save_to_file(self, output_dir: str):
        """保存收集的JS文件到目录"""
        output_path = Path(output_dir)
        output_path.mkdir(parents=True, exist_ok=True)
        
        for js_file in self.collected_js:
            filename = js_file.filename
            filepath = output_path / filename
            
            # 避免文件名冲突
            if filepath.exists():
                filepath = output_path / f"{filepath.stem}_{hash(js_file.url)}{filepath.suffix}"
            
            with open(filepath, 'w', encoding='utf-8') as f:
                f.write(js_file.content)
        
        return list(output_path.glob('*.js'))


async def collect_js_async(url: str, **kwargs) -> CollectResult:
    """异步收集JS文件的便捷函数"""
    collector = JSCollector()
    return await collector.collect_with_playwright(url, **kwargs)


def collect_js(url: str, **kwargs) -> CollectResult:
    """收集JS文件的便捷函数（同步）"""
    collector = JSCollector()
    
    try:
        # 尝试使用Playwright
        import asyncio
        return asyncio.run(collector.collect_with_playwright(url, **kwargs))
    except ImportError:
        # 回退到直接下载
        return collector.collect_direct(url)
