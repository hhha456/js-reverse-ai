js-reverse-ai
├── js_locator/          # 核心包
│   ├── __init__.py
│   ├── collector.py     # JS收集器
│   ├── scanner.py       # 关键字扫描
│   ├── tracer.py        # 调用链追踪
│   ├── coverage.py      # 覆盖率分析
│   ├── reporter.py      # 报告输出
│   └── utils/
│       ├── __init__.py
│       ├── ast_parser.py    # AST解析工具
│       └── keywords.py      # 加密关键字库
├── examples/            # 示例
├── main.py              # 入口
├── requirements.txt
└── README.md
