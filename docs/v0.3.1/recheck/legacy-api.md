# Go 结构检查与 CWE-327

`go-request-4` 在既有 Go AST 引擎中增加 `RA-STRUCT-GO-LEGACY-API`。依据是 Go 包文档对 [des](https://pkg.go.dev/crypto/des)、[rc4](https://pkg.go.dev/crypto/rc4)、[blowfish](https://pkg.go.dev/golang.org/x/crypto/blowfish)、[CFB 与 OFB](https://pkg.go.dev/crypto/cipher) 和 [EncryptPKCS1v15](https://pkg.go.dev/crypto/rsa#EncryptPKCS1v15) 的弃用或安全使用说明。该项只审查 API 选型。结果为 STRUCTURAL_MATCH，无 HTTP Flow 归因，不断言可达性、实际用途或运行时影响。

只识别明确的包导入与直接调用，要求方法和实参数量匹配。主证据取调用，附加证据取 import，均只保留坐标、说明和摘要。任意同名第三方包、未调用的函数值、同名变量、注释或一般 cipher 调用都不能单独触发。检查没有编译或执行样本，不加载外部依赖。只做本地名称解析，不能替代编译器的跨文件类型分析。未建模的作用域变化可能遮蔽包名。部分兼容性场景需要人工判断。

对 [测试](../../../tests/unit/test_go_legacy_api.py) 中的 8 个 API 分别检查正常命中、错误包、遮蔽、参数不符、注释、未调用、关闭结构规则和关闭 Flow，另检查链式 receiver。静态语料独立回放 1,350 个 Go 文件，13 个原 FN 的调用行同时满足既有操作行、CWE、文件及摘要约束，未命中其他文件。所有样本继续进入正式评分。该增益由 Go 结构检查贡献，不更改 Semgrep pack 或冻结映射。
