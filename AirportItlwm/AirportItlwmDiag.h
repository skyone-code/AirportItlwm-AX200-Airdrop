//
// AirportItlwmDiag.h
//
// 诊断/探针总开关。
//   ITL_DIAG_ENABLED = 1  调试构建：所有探针原样执行，ioreg 键齐全。
//   ITL_DIAG_ENABLED = 0  发行构建：ITL_DIAG(...) 里的语句编进一个
//                         constexpr-false 分支，-O2 下被常量折叠，既不会执行，
//                         字符串常量也不会进入二进制。
//
// 关闭时写成 if (kItlDiagOff)，而不是直接丢掉实参：语句里的变量在语法上仍被
// “使用”，因此不会触发 unused-variable / unused-function 告警，源码得以完整保留。
//
#ifndef AirportItlwmDiag_h
#define AirportItlwmDiag_h

#ifndef ITL_DIAG_ENABLED
#define ITL_DIAG_ENABLED 0
#endif

#if ITL_DIAG_ENABLED
#define ITL_DIAG(stmt) do { stmt; } while (0)
#define ITL_DIAG_ONLY(...) __VA_ARGS__
#else
static constexpr bool kItlDiagOff = false;
#define ITL_DIAG(stmt) do { if (kItlDiagOff) { stmt; } } while (0)
#define ITL_DIAG_ONLY(...)
#endif

#endif
