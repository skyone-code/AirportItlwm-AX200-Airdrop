//
// AirportItlwmDiag.h
//
// Diagnostic/probe master switch.
//   ITL_DIAG_ENABLED = 1  debug build: probes and ioreg keys are emitted.
//   ITL_DIAG_ENABLED = 0  release build: ITL_DIAG(...) and ITL_DIAG_PROP(...)
//                         compile to constant-false branches, so the optimizer
//                         removes the statements and their string literals.
//
#ifndef AirportItlwmDiag_h
#define AirportItlwmDiag_h

#ifndef ITL_DIAG_ENABLED
#define ITL_DIAG_ENABLED 0
#endif

#if ITL_DIAG_ENABLED
#define ITL_DIAG(stmt) do { stmt; } while (0)
#define ITL_DIAG_ONLY(...) __VA_ARGS__
#define ITL_DIAG_PROP(obj, ...) ((obj)->setProperty(__VA_ARGS__))
#else
static constexpr bool kItlDiagOff = false;
#define ITL_DIAG(stmt) do { if (kItlDiagOff) { stmt; } } while (0)
#define ITL_DIAG_ONLY(...)
#define ITL_DIAG_PROP(obj, ...) (kItlDiagOff && (obj)->setProperty(__VA_ARGS__))
#endif

#endif
