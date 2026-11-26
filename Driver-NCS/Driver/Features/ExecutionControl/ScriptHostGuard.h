#pragma once

#ifndef _SCRIPT_HOST_GUARD_H_
#define _SCRIPT_HOST_GUARD_H_

#include "DlpDriver.h"

//
// V3.3: Script Host Guard
// Module kiểm soát và ngăn chặn các Script Host (cmd.exe, powershell.exe, wscript.exe...)
// mở các tệp kịch bản (.bat, .cmd, .ps1, .vbs, .js...) trên volume USB để thực thi.
//

BOOLEAN
DlpIsTrustedWindowsPath(
    _In_opt_ PCUNICODE_STRING Path,
    _In_ BOOLEAN AllowSystemRootPrefix
);

FLT_PREOP_CALLBACK_STATUS
DlpScriptHostGuardPreCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects
);

#endif // _SCRIPT_HOST_GUARD_H_
