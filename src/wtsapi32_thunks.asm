; MSVC ml64 transparent tail-jump thunks for all 69 System32\wtsapi32.dll exports.
; Hot path preserves stack frame and all registers; cold path preserves Win64
; integer arg registers (rcx/rdx/r8/r9) with 16-byte stack alignment before calling
; EnsureRealWtsLoaded(). None of the 69 WTSAPI32 exports accept XMM/float args.

EXTERN EnsureRealWtsLoaded : PROC

.code

DEFINE_WTS_PROXY MACRO fname
    LOCAL init_lbl, fail_lbl
    EXTERN g_real_&fname : QWORD
    PUBLIC Proxy_&fname
Proxy_&fname PROC
    mov rax, qword ptr [g_real_&fname]
    test rax, rax
    jz init_lbl
    jmp rax
init_lbl:
    push rcx
    push rdx
    push r8
    push r9
    sub rsp, 40
    call EnsureRealWtsLoaded
    add rsp, 40
    pop r9
    pop r8
    pop rdx
    pop rcx
    mov rax, qword ptr [g_real_&fname]
    test rax, rax
    jz fail_lbl
    jmp rax
fail_lbl:
    xor eax, eax
    ret
Proxy_&fname ENDP
ENDM

DEFINE_WTS_PROXY IsInteractiveUserSession
DEFINE_WTS_PROXY QueryActiveSession
DEFINE_WTS_PROXY QueryUserToken
DEFINE_WTS_PROXY RegisterUsertokenForNoWinlogon
DEFINE_WTS_PROXY WTSCloseServer
DEFINE_WTS_PROXY WTSConnectSessionA
DEFINE_WTS_PROXY WTSConnectSessionW
DEFINE_WTS_PROXY WTSCreateListenerA
DEFINE_WTS_PROXY WTSCreateListenerW
DEFINE_WTS_PROXY WTSDisconnectSession
DEFINE_WTS_PROXY WTSEnableChildSessions
DEFINE_WTS_PROXY WTSEnumerateListenersA
DEFINE_WTS_PROXY WTSEnumerateListenersW
DEFINE_WTS_PROXY WTSEnumerateProcessesA
DEFINE_WTS_PROXY WTSEnumerateProcessesExA
DEFINE_WTS_PROXY WTSEnumerateProcessesExW
DEFINE_WTS_PROXY WTSEnumerateProcessesW
DEFINE_WTS_PROXY WTSEnumerateServersA
DEFINE_WTS_PROXY WTSEnumerateServersW
DEFINE_WTS_PROXY WTSEnumerateSessionsA
DEFINE_WTS_PROXY WTSEnumerateSessionsExA
DEFINE_WTS_PROXY WTSEnumerateSessionsExW
DEFINE_WTS_PROXY WTSEnumerateSessionsW
DEFINE_WTS_PROXY WTSFreeMemory
DEFINE_WTS_PROXY WTSFreeMemoryExA
DEFINE_WTS_PROXY WTSFreeMemoryExW
DEFINE_WTS_PROXY WTSGetChildSessionId
DEFINE_WTS_PROXY WTSGetListenerSecurityA
DEFINE_WTS_PROXY WTSGetListenerSecurityW
DEFINE_WTS_PROXY WTSIsChildSessionsEnabled
DEFINE_WTS_PROXY WTSLogoffSession
DEFINE_WTS_PROXY WTSOpenServerA
DEFINE_WTS_PROXY WTSOpenServerExA
DEFINE_WTS_PROXY WTSOpenServerExW
DEFINE_WTS_PROXY WTSOpenServerW
DEFINE_WTS_PROXY WTSQueryListenerConfigA
DEFINE_WTS_PROXY WTSQueryListenerConfigW
DEFINE_WTS_PROXY WTSQuerySessionInformationA
DEFINE_WTS_PROXY WTSQuerySessionInformationW
DEFINE_WTS_PROXY WTSQueryUserConfigA
DEFINE_WTS_PROXY WTSQueryUserConfigW
DEFINE_WTS_PROXY WTSQueryUserToken
DEFINE_WTS_PROXY WTSRegisterSessionNotification
DEFINE_WTS_PROXY WTSRegisterSessionNotificationEx
DEFINE_WTS_PROXY WTSSendMessageA
DEFINE_WTS_PROXY WTSSendMessageW
DEFINE_WTS_PROXY WTSSetListenerSecurityA
DEFINE_WTS_PROXY WTSSetListenerSecurityW
DEFINE_WTS_PROXY WTSSetRenderHint
DEFINE_WTS_PROXY WTSSetSessionInformationA
DEFINE_WTS_PROXY WTSSetSessionInformationW
DEFINE_WTS_PROXY WTSSetUserConfigA
DEFINE_WTS_PROXY WTSSetUserConfigW
DEFINE_WTS_PROXY WTSShutdownSystem
DEFINE_WTS_PROXY WTSStartRemoteControlSessionA
DEFINE_WTS_PROXY WTSStartRemoteControlSessionW
DEFINE_WTS_PROXY WTSStopRemoteControlSession
DEFINE_WTS_PROXY WTSTerminateProcess
DEFINE_WTS_PROXY WTSUnRegisterSessionNotification
DEFINE_WTS_PROXY WTSUnRegisterSessionNotificationEx
DEFINE_WTS_PROXY WTSVirtualChannelClose
DEFINE_WTS_PROXY WTSVirtualChannelOpen
DEFINE_WTS_PROXY WTSVirtualChannelOpenEx
DEFINE_WTS_PROXY WTSVirtualChannelPurgeInput
DEFINE_WTS_PROXY WTSVirtualChannelPurgeOutput
DEFINE_WTS_PROXY WTSVirtualChannelQuery
DEFINE_WTS_PROXY WTSVirtualChannelRead
DEFINE_WTS_PROXY WTSVirtualChannelWrite
DEFINE_WTS_PROXY WTSWaitSystemEvent

END
