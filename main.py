#!/usr/bin/env python3
"""
JS Reverse AI - JavaScript代码定位工具
主入口文件

使用方法:
    python main.py <url>                    # 分析URL
    python main.py <url> --output report   # 指定输出目录
    python main.py --demo                   # 运行演示
"""

import argparse
import asyncio
import sys
from pathlib import Path
from typing import Optional

# 添加项目根目录到路径
sys.path.insert(0, str(Path(__file__).parent))

from js_locator.collector import JSCollector, collect_js
from js_locator.scanner import KeywordScanner
from js_locator.tracer import CallChainTracer
from js_locator.coverage import CoverageAnalyzer, analyze_coverage_simple
from js_locator.reporter import Reporter, generate_report


def print_header():
    """打印标题"""
    banner = """
    ╔═══════════════════════════════════════════════════╗
    ║       JS Reverse AI - JavaScript代码定位工具       ║
    ║                                                   ║
    ║   🔍 自动收集JS文件                                ║
    ║   🎯 扫描加密相关关键字                             ║
    ║   🔗 追踪函数调用链                                ║
    ║   📊 分析代码覆盖率                                 ║
    ╚═══════════════════════════════════════════════════╝
    """
    print(banner)


def print_step(step: int, total: int, description: str):
    """打印步骤信息"""
    print(f"\n[{step}/{total}] {description}")
    print("-" * 50)


async def analyze_url(
    url: str,
    output_dir: Optional[str] = None,
    use_browser: bool = True,
    verbose: bool = False
):
    """
    分析指定URL的JavaScript代码
    
    Args:
        url: 目标URL
        output_dir: 输出目录
        use_browser: 是否使用浏览器（需要安装playwright）
        verbose: 是否输出详细信息
    """
    print_header()
    
    # 确定输出目录
    if output_dir:
        output_path = Path(output_dir)
    else:
        output_path = Path(__file__).parent / "output" / url.replace("://", "_").replace("/", "_")
    output_path.mkdir(parents=True, exist_ok=True)
    
    # ============ 步骤1: 收集JS文件 ============
    print_step(1, 4, "收集JavaScript文件")
    
    collector = JSCollector()
    
    try:
        if use_browser:
            print("使用浏览器自动化收集...")
            collector_result = await collector.collect_with_playwright(
                url,
                intercept_js=True,
                wait_for_network_idle=True,
                timeout=60000
            )
        else:
            print("使用直接下载模式...")
            collector_result = collector.collect_direct(url)
    except Exception as e:
        print(f"收集失败: {e}")
        print("尝试使用直接下载模式...")
        collector_result = collector.collect_direct(url)
    
    print(f"✓ 收集完成: {len(collector_result.js_files)} 个JS文件")
    print(f"  总大小: {collector_result.total_size / 1024:.2f} KB")
    print(f"  框架: {collector_result.main_framework or 'Unknown'}")
    
    # 保存收集的文件
    saved_files = collector.save_to_file(str(output_path / "js_files"))
    print(f"  已保存到: {output_path / 'js_files'}")
    
    # ============ 步骤2: 关键字扫描 ============
    print_step(2, 4, "扫描加密相关关键字")
    
    scanner = KeywordScanner()
    scan_results = scanner.scan_multiple([
        (f.filename, f.content) for f in collector_result.js_files
    ])
    
    # 按评分排序
    scan_results.sort(key=lambda x: x.score, reverse=True)
    
    print(f"✓ 扫描完成:")
    for i, result in enumerate(scan_results[:5], 1):
        status = "🔴" if result.score >= 70 else "🟡" if result.score >= 50 else "🟢"
        print(f"  {status} #{i} {result.filename[:40]:<40} 评分: {result.score:.1f}")
    
    # ============ 步骤3: 调用链追踪 ============
    print_step(3, 4, "追踪函数调用链")
    
    tracer = CallChainTracer()
    tracer.add_multiple_files([
        (f.filename, f.content) for f in collector_result.js_files
    ])
    
    tracer_result = tracer.analyze()
    
    print(f"✓ 追踪完成:")
    print(f"  发现函数: {len(tracer.function_definitions)}")
    print(f"  调用关系: {len(tracer.call_graph.edges)}")
    print(f"  入口函数: {len(tracer_result.entry_functions)}")
    print(f"  加密函数: {len(tracer_result.encryption_functions)}")
    print(f"  调用链: {len(tracer_result.chains_to_encryption)}")
    
    # 显示关键调用链
    if tracer_result.chains_to_encryption:
        print("\n  🔗 关键调用链:")
        for chain in tracer_result.chains_to_encryption[:5]:
            path_str = " → ".join(chain.path[:6])
            if len(chain.path) > 6:
                path_str += " → ..."
            print(f"     {path_str}")
    
    # ============ 步骤4: 生成报告 ============
    print_step(4, 4, "生成分析报告")
    
    report = generate_report(
        url=url,
        collector_result=collector_result,
        scan_results=scan_results,
        tracer_result=tracer_result,
        coverage_result=None
    )
    
    # 保存报告
    report_path = output_path / "analysis_report.md"
    report.save_markdown(str(report_path))
    print(f"✓ Markdown报告: {report_path}")
    
    json_path = output_path / "analysis_report.json"
    report.save(str(json_path))
    print(f"✓ JSON报告: {json_path}")
    
    # 打印摘要
    reporter = Reporter()
    reporter.report = report
    reporter.print_summary()
    
    # 调用图
    graph_path = output_path / "call_graph.md"
    with open(graph_path, 'w', encoding='utf-8') as f:
        f.write(tracer.export_call_graph())
    print(f"✓ 调用图: {graph_path}")
    
    return report


def run_demo():
    """运行演示"""
    print_header()
    
    # 使用示例JS代码进行演示
    demo_js_files = [
        ("login.js", """
            // 登录页面JS
            const API_BASE = 'https://api.example.com';
            
            function handleLogin(username, password) {
                const encryptedPwd = encryptPassword(password);
                const timestamp = Date.now();
                const sign = generateSign(username, timestamp);
                
                return fetch(API_BASE + '/login', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'X-Sign': sign,
                        'X-Timestamp': timestamp
                    },
                    body: JSON.stringify({
                        username: username,
                        password: encryptedPwd
                    })
                });
            }
            
            function encryptPassword(password) {
                // AES加密
                const key = CryptoJS.enc.Hex.parse('0123456789abcdef');
                const iv = CryptoJS.lib.WordArray.random(16);
                const encrypted = CryptoJS.AES.encrypt(password, key, { iv: iv });
                return iv.concat(encrypted.ciphertext).toString(CryptoJS.enc.Base64);
            }
            
            function generateSign(username, timestamp) {
                const data = username + timestamp + 'secret_key';
                return CryptoJS.SHA256(data).toString();
            }
            
            function hashPassword(password) {
                return md5(password + 'salt').toString();
            }
            
            // 事件绑定
            document.querySelector('#login-btn').addEventListener('click', handleLogin);
        """),
        ("utils.js", """
            // 工具函数
            function formatDate(date) {
                return date.toISOString().split('T')[0];
            }
            
            function md5(str) {
                return CryptoJS.MD5(str).toString();
            }
            
            function sha256(str) {
                return CryptoJS.SHA256(str).toString();
            }
        """),
        ("main.js", """
            // 主入口
            import { handleLogin } from './login.js';
            
            function init() {
                console.log('App initialized');
                setupEventListeners();
            }
            
            function setupEventListeners() {
                const form = document.getElementById('login-form');
                form.addEventListener('submit', (e) => {
                    e.preventDefault();
                    const username = document.getElementById('username').value;
                    const password = document.getElementById('password').value;
                    handleLogin(username, password);
                });
            }
            
            init();
        """),
    ]
    
    print("运行演示分析...\n")
    
    # 演示扫描
    print_step(1, 3, "关键字扫描演示")
    
    scanner = KeywordScanner()
    scan_results = scanner.scan_multiple(demo_js_files)
    scan_results.sort(key=lambda x: x.score, reverse=True)
    
    print(f"扫描了 {len(demo_js_files)} 个文件:")
    for result in scan_results:
        print(f"  📄 {result.filename}: 评分={result.score:.1f}, 匹配={len(result.matches)}, 可疑函数={result.suspicious_functions}")
    
    # 演示调用链追踪
    print_step(2, 3, "调用链追踪演示")
    
    tracer = CallChainTracer()
    tracer.add_multiple_files(demo_js_files)
    tracer_result = tracer.analyze()
    
    print(f"发现函数: {len(tracer.function_definitions)}")
    print(f"入口函数: {tracer_result.entry_functions}")
    print(f"加密函数: {tracer_result.encryption_functions}")
    print(f"调用链: {len(tracer_result.chains_to_encryption)}")
    
    if tracer_result.chains_to_encryption:
        print("\n关键调用链:")
        for chain in tracer_result.chains_to_encryption:
            print(f"  🔐 {' → '.join(chain.path)}")
    
    # 生成报告
    print_step(3, 3, "生成报告演示")
    
    report = generate_report(
        url="https://demo.example.com",
        collector_result=None,
        scan_results=scan_results,
        tracer_result=tracer_result
    )
    
    # 通过reporter生成markdown
    reporter = Reporter()
    reporter.report = report
    print(reporter.to_markdown())


def main():
    parser = argparse.ArgumentParser(
        description="JS Reverse AI - JavaScript代码定位与分析工具",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  python main.py https://example.com/login          # 分析网站
  python main.py --demo                             # 运行演示
  python main.py https://example.com --output ./reports  # 指定输出目录

前置要求:
  - 使用浏览器模式需要安装: pip install playwright && playwright install chromium
  - 使用直接下载模式需要安装: pip install httpx
        """
    )
    
    parser.add_argument('url', nargs='?', help='目标URL')
    parser.add_argument('--output', '-o', help='输出目录')
    parser.add_argument('--no-browser', action='store_true', help='不使用浏览器（快速模式）')
    parser.add_argument('--verbose', '-v', action='store_true', help='详细输出')
    parser.add_argument('--demo', action='store_true', help='运行演示')
    
    args = parser.parse_args()
    
    if args.demo:
        run_demo()
        return
    
    if not args.url:
        parser.print_help()
        print("\n❌ 请提供目标URL或使用 --demo 运行演示")
        return
    
    # 运行分析
    try:
        asyncio.run(analyze_url(
            url=args.url,
            output_dir=args.output,
            use_browser=not args.no_browser,
            verbose=args.verbose
        ))
    except KeyboardInterrupt:
        print("\n\n❌ 用户中断")
    except Exception as e:
        print(f"\n\n❌ 分析失败: {e}")
        import traceback
        traceback.print_exc()


if __name__ == "__main__":
    main()
