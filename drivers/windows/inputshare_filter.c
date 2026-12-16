#include <ntifs.h>
#include <wdf.h>
#include <kbdmou.h>
#include <ntddkbd.h>
#include <ntddmou.h>
#include <initguid.h>
#include <devpkey.h>

#include "inputshare_filter.h"

#define INPUTSHARE_RING_CAP 1024u
#define INPUTSHARE_KEY_BITMAP_BITS 512u
#define INPUTSHARE_KEY_BITMAP_BYTES (INPUTSHARE_KEY_BITMAP_BITS / 8u)
#define INPUTSHARE_MOUSE_BUTTONS_MASK 0x001Fu

typedef struct _FILTER_DEVICE_CONTEXT {
    LIST_ENTRY Link;
    WDFDEVICE Device;
    WDFSPINLOCK Lock;
    WDFTIMER LeaseTimer;
    CONNECT_DATA UpperConnectData;
    UINT32 Kind;
    BOOLEAN Connected;
    BOOLEAN Removed;
    BOOLEAN Captured;
    BOOLEAN EmergencyStopped;
    BOOLEAN LeaseExpired;
    BOOLEAN Overflowed;
    WDFFILEOBJECT OwnerFile;
    ULONGLONG LeaseDeadline100ns;
    WCHAR InstanceId[INPUTSHARE_FILTER_MAX_ID];
    UCHAR HeldKeys[INPUTSHARE_KEY_BITMAP_BYTES];
    USHORT HeldKeyCount;
    USHORT HeldButtons;
    UCHAR ModifierMask;
    UINT32 RingHead;
    UINT32 RingTail;
    UINT32 RingCount;
    INPUTSHARE_KERNEL_EVENT Ring[INPUTSHARE_RING_CAP];
} FILTER_DEVICE_CONTEXT, *PFILTER_DEVICE_CONTEXT;

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(FILTER_DEVICE_CONTEXT, FilterDeviceGetContext)

typedef struct _FILTER_FILE_CONTEXT {
    PFILTER_DEVICE_CONTEXT CapturedDevice;
} FILTER_FILE_CONTEXT, *PFILTER_FILE_CONTEXT;

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(FILTER_FILE_CONTEXT, FilterFileGetContext)

static WDFDRIVER g_Driver = NULL;
static WDFWAITLOCK g_GlobalLock = NULL;
static LIST_ENTRY g_DeviceList;
static ULONG g_DeviceCount = 0;
static WDFDEVICE g_ControlDevice = NULL;
static WDFQUEUE g_ControlReadQueue = NULL;

DRIVER_INITIALIZE DriverEntry;
EVT_WDF_DRIVER_UNLOAD FilterEvtDriverUnload;
EVT_WDF_DRIVER_DEVICE_ADD FilterEvtDeviceAdd;
EVT_WDF_OBJECT_CONTEXT_CLEANUP FilterEvtDeviceCleanup;
EVT_WDF_OBJECT_CONTEXT_CLEANUP FilterEvtControlCleanup;
EVT_WDF_IO_QUEUE_IO_INTERNAL_DEVICE_CONTROL FilterEvtIoInternalDeviceControl;
EVT_WDF_IO_QUEUE_IO_DEVICE_CONTROL FilterEvtIoDeviceControl;
EVT_WDF_DEVICE_FILE_CREATE FilterEvtFileCreate;
EVT_WDF_FILE_CLEANUP FilterEvtFileCleanup;
EVT_WDF_TIMER FilterEvtLeaseTimer;

static VOID FilterKeyboardServiceCallback(
    _In_ PVOID NormalContext,
    _In_ PVOID SystemArgument1,
    _In_ PVOID SystemArgument2,
    _Inout_ PVOID SystemArgument3
);

static VOID FilterMouseServiceCallback(
    _In_ PVOID NormalContext,
    _In_ PVOID SystemArgument1,
    _In_ PVOID SystemArgument2,
    _Inout_ PVOID SystemArgument3
);

static ULONGLONG ClampLease100ns(_In_ UINT32 leaseMs) {
    if (leaseMs < INPUTSHARE_FILTER_MIN_LEASE_MS) {
        leaseMs = INPUTSHARE_FILTER_MIN_LEASE_MS;
    } else if (leaseMs > INPUTSHARE_FILTER_MAX_LEASE_MS) {
        leaseMs = INPUTSHARE_FILTER_MAX_LEASE_MS;
    }
    return (ULONGLONG)leaseMs * 10000ULL;
}

static VOID CompletePendingRead(
    _In_ WDFREQUEST request,
    _In_ const INPUTSHARE_EVENT_BATCH *batch,
    _In_ NTSTATUS status
) {
    if (!request) {
        return;
    }
    if (!NT_SUCCESS(status)) {
        WdfRequestComplete(request, status);
        return;
    }
    PVOID outBuf = NULL;
    size_t outLen = 0;
    NTSTATUS bufStatus = WdfRequestRetrieveOutputBuffer(
        request,
        sizeof(INPUTSHARE_EVENT_BATCH),
        &outBuf,
        &outLen
    );
    if (!NT_SUCCESS(bufStatus) || outLen < sizeof(INPUTSHARE_EVENT_BATCH)) {
        WdfRequestComplete(request, NT_SUCCESS(bufStatus) ? STATUS_BUFFER_TOO_SMALL : bufStatus);
        return;
    }
    RtlCopyMemory(outBuf, batch, sizeof(INPUTSHARE_EVENT_BATCH));
    WdfRequestCompleteWithInformation(request, STATUS_SUCCESS, sizeof(INPUTSHARE_EVENT_BATCH));
}

static WDFREQUEST PopPendingReadLocked(_In_opt_ WDFFILEOBJECT ownerFile) {
    WDFREQUEST found = NULL;
    WDFREQUEST retrieved = NULL;
    WDFQUEUE queue = g_ControlReadQueue;
    if (!ownerFile || !queue) {
        return NULL;
    }
    NTSTATUS status = WdfIoQueueFindRequest(queue, NULL, ownerFile, NULL, &found);
    if (!NT_SUCCESS(status) || !found) {
        return NULL;
    }
    status = WdfIoQueueRetrieveFoundRequest(queue, found, &retrieved);
    WdfObjectDereference(found);
    return NT_SUCCESS(status) ? retrieved : NULL;
}

static VOID DrainRingLocked(
    _Inout_ PFILTER_DEVICE_CONTEXT ctx,
    _Out_ INPUTSHARE_EVENT_BATCH *batch
) {
    RtlZeroMemory(batch, sizeof(*batch));
    batch->version = INPUTSHARE_FILTER_VERSION;
    if (ctx->EmergencyStopped) {
        batch->flags |= INPUTSHARE_BATCH_EMERGENCY;
    }
    if (ctx->LeaseExpired) {
        batch->flags |= INPUTSHARE_BATCH_EXPIRED;
    }
    if (ctx->Overflowed) {
        batch->flags |= INPUTSHARE_BATCH_OVERFLOW;
    }
    while (ctx->RingCount > 0 && batch->count < INPUTSHARE_FILTER_MAX_EVENTS) {
        batch->events[batch->count++] = ctx->Ring[ctx->RingTail];
        ctx->RingTail = (ctx->RingTail + 1u) % INPUTSHARE_RING_CAP;
        ctx->RingCount--;
    }
}

static BOOLEAN PushEventLocked(
    _Inout_ PFILTER_DEVICE_CONTEXT ctx,
    _In_ const INPUTSHARE_KERNEL_EVENT *ev
) {
    if (ev->kind == INPUTSHARE_EVENT_MOUSE &&
        ev->flags == 0 &&
        ev->button_flags == 0 &&
        ctx->RingCount > 0) {
        UINT32 lastIdx = (ctx->RingHead + INPUTSHARE_RING_CAP - 1u) % INPUTSHARE_RING_CAP;
        INPUTSHARE_KERNEL_EVENT *last = &ctx->Ring[lastIdx];
        if (last->kind == INPUTSHARE_EVENT_MOUSE &&
            last->flags == 0 &&
            last->button_flags == 0) {
            INT64 nx = (INT64)last->dx + (INT64)ev->dx;
            INT64 ny = (INT64)last->dy + (INT64)ev->dy;
            if (nx >= MINLONG && nx <= MAXLONG && ny >= MINLONG && ny <= MAXLONG) {
                last->dx = (INT32)nx;
                last->dy = (INT32)ny;
                return TRUE;
            }
        }
    }
    if (ctx->RingCount >= INPUTSHARE_RING_CAP) {
        ctx->Overflowed = TRUE;
        return FALSE;
    }
    ctx->Ring[ctx->RingHead] = *ev;
    ctx->RingHead = (ctx->RingHead + 1u) % INPUTSHARE_RING_CAP;
    ctx->RingCount++;
    return TRUE;
}

static VOID UpdateHeldKeyLocked(
    _Inout_ PFILTER_DEVICE_CONTEXT ctx,
    _In_ const KEYBOARD_INPUT_DATA *data,
    _Out_ BOOLEAN *emergencyPressed
) {
    *emergencyPressed = FALSE;
    if (data->Flags & KEY_E1) {
        return;
    }
    BOOLEAN down = !(data->Flags & KEY_BREAK);
    USHORT slot = (USHORT)((data->MakeCode & 0xFFu) | ((data->Flags & KEY_E0) ? 0x100u : 0u));
    if (slot < INPUTSHARE_KEY_BITMAP_BITS) {
        UCHAR mask = (UCHAR)(1u << (slot & 7u));
        UCHAR *cell = &ctx->HeldKeys[slot >> 3];
        BOOLEAN wasDown = ((*cell) & mask) != 0;
        if (down && !wasDown) {
            *cell |= mask;
            ctx->HeldKeyCount++;
        } else if (!down && wasDown) {
            *cell &= (UCHAR)~mask;
            if (ctx->HeldKeyCount > 0) {
                ctx->HeldKeyCount--;
            }
        }
    }

    UCHAR modBit = 0;
    if (data->MakeCode == 0x1D) {
        modBit = (data->Flags & KEY_E0) ? 0x02u : 0x01u;
    } else if (data->MakeCode == 0x38) {
        modBit = (data->Flags & KEY_E0) ? 0x08u : 0x04u;
    }
    if (modBit != 0) {
        if (down) {
            ctx->ModifierMask |= modBit;
        } else {
            ctx->ModifierMask &= (UCHAR)~modBit;
        }
    }

    if (down &&
        data->MakeCode == 0x01 &&
        !(data->Flags & KEY_E0) &&
        (ctx->ModifierMask & 0x03u) != 0 &&
        (ctx->ModifierMask & 0x0Cu) != 0) {
        *emergencyPressed = TRUE;
    }
}

static VOID UpdateHeldButtonsLocked(
    _Inout_ PFILTER_DEVICE_CONTEXT ctx,
    _In_ const MOUSE_INPUT_DATA *data
) {
    static const USHORT downFlags[5] = {
        MOUSE_LEFT_BUTTON_DOWN,
        MOUSE_RIGHT_BUTTON_DOWN,
        MOUSE_MIDDLE_BUTTON_DOWN,
        MOUSE_BUTTON_4_DOWN,
        MOUSE_BUTTON_5_DOWN
    };
    static const USHORT upFlags[5] = {
        MOUSE_LEFT_BUTTON_UP,
        MOUSE_RIGHT_BUTTON_UP,
        MOUSE_MIDDLE_BUTTON_UP,
        MOUSE_BUTTON_4_UP,
        MOUSE_BUTTON_5_UP
    };
    for (ULONG i = 0; i < 5; i++) {
        if (data->ButtonFlags & downFlags[i]) {
            ctx->HeldButtons |= (USHORT)(1u << i);
        }
        if (data->ButtonFlags & upFlags[i]) {
            ctx->HeldButtons &= (USHORT)~(1u << i);
        }
    }
}

static BOOLEAN IsDeviceInListLocked(_In_opt_ PFILTER_DEVICE_CONTEXT target) {
    if (!target) {
        return FALSE;
    }
    for (PLIST_ENTRY entry = g_DeviceList.Flink; entry != &g_DeviceList; entry = entry->Flink) {
        PFILTER_DEVICE_CONTEXT ctx = CONTAINING_RECORD(entry, FILTER_DEVICE_CONTEXT, Link);
        if (ctx == target) {
            return TRUE;
        }
    }
    return FALSE;
}

static VOID RevokeCaptureLocked(
    _Inout_ PFILTER_DEVICE_CONTEXT ctx,
    _In_ BOOLEAN emergency,
    _In_ BOOLEAN expired,
    _In_ BOOLEAN overflow,
    _In_ BOOLEAN clearOwner,
    _Out_ WDFREQUEST *pendingRead,
    _Out_ INPUTSHARE_EVENT_BATCH *batch
) {
    *pendingRead = NULL;
    RtlZeroMemory(batch, sizeof(*batch));
    if (!ctx->Captured) {
        if (clearOwner) {
            ctx->OwnerFile = NULL;
        }
        return;
    }
    WDFFILEOBJECT owner = ctx->OwnerFile;
    ctx->Captured = FALSE;
    ctx->LeaseDeadline100ns = 0;
    if (clearOwner) {
        ctx->OwnerFile = NULL;
    }
    if (emergency) {
        ctx->EmergencyStopped = TRUE;
    }
    if (expired) {
        ctx->LeaseExpired = TRUE;
    }
    if (overflow) {
        ctx->Overflowed = TRUE;
    }
    if (owner) {
        *pendingRead = PopPendingReadLocked(owner);
        if (*pendingRead) {
            DrainRingLocked(ctx, batch);
        }
    }
    ctx->RingHead = 0;
    ctx->RingTail = 0;
    ctx->RingCount = 0;
}

static BOOLEAN EqualInstanceId(
    _In_reads_(INPUTSHARE_FILTER_MAX_ID) const WCHAR *a,
    _In_reads_(INPUTSHARE_FILTER_MAX_ID) const WCHAR *b
) {
    for (ULONG i = 0; i < INPUTSHARE_FILTER_MAX_ID; i++) {
        WCHAR ca = a[i];
        WCHAR cb = b[i];
        if (ca >= L'a' && ca <= L'z') ca -= (L'a' - L'A');
        if (cb >= L'a' && cb <= L'z') cb -= (L'a' - L'A');
        if (ca != cb) {
            return FALSE;
        }
        if (ca == L'\0') {
            return TRUE;
        }
    }
    return FALSE;
}

static BOOLEAN HasNullTerminator(_In_reads_(maxChars) const WCHAR *text, _In_ ULONG maxChars) {
    for (ULONG i = 0; i < maxChars; i++) {
        if (text[i] == L'\0') {
            return i > 0;
        }
    }
    return FALSE;
}

VOID FilterEvtLeaseTimer(_In_ WDFTIMER timer) {
    PFILTER_DEVICE_CONTEXT ctx = FilterDeviceGetContext(WdfTimerGetParentObject(timer));
    WDFREQUEST pending = NULL;
    INPUTSHARE_EVENT_BATCH batch;
    BOOLEAN stopTimer = FALSE;

    WdfSpinLockAcquire(ctx->Lock);
    if (!ctx->Captured) {
        stopTimer = TRUE;
    } else if (KeQueryInterruptTime() >= ctx->LeaseDeadline100ns) {
        RevokeCaptureLocked(ctx, FALSE, TRUE, FALSE, FALSE, &pending, &batch);
        stopTimer = TRUE;
    }
    WdfSpinLockRelease(ctx->Lock);

    if (stopTimer) {
        WdfTimerStop(timer, FALSE);
    }
    if (pending) {
        CompletePendingRead(pending, &batch, STATUS_SUCCESS);
    }
}

static VOID FilterKeyboardServiceCallback(
    _In_ PVOID NormalContext,
    _In_ PVOID SystemArgument1,
    _In_ PVOID SystemArgument2,
    _Inout_ PVOID SystemArgument3
) {
    if (!NormalContext) {
        return;
    }
    WDFDEVICE device = WdfWdmDeviceGetWdfDeviceHandle((PDEVICE_OBJECT)NormalContext);
    PFILTER_DEVICE_CONTEXT ctx = FilterDeviceGetContext(device);
    PKEYBOARD_INPUT_DATA start = (PKEYBOARD_INPUT_DATA)SystemArgument1;
    PKEYBOARD_INPUT_DATA end = (PKEYBOARD_INPUT_DATA)SystemArgument2;
    PULONG consumed = (PULONG)SystemArgument3;

    if (!start || !end || end <= start) {
        if (ctx->UpperConnectData.ClassService) {
            (*(PSERVICE_CALLBACK_ROUTINE)ctx->UpperConnectData.ClassService)(
                ctx->UpperConnectData.ClassDeviceObject,
                SystemArgument1,
                SystemArgument2,
                SystemArgument3
            );
        }
        return;
    }

    PKEYBOARD_INPUT_DATA passStart = NULL;
    WDFREQUEST pending = NULL;
    INPUTSHARE_EVENT_BATCH batch;
    BOOLEAN hasPending = FALSE;
    BOOLEAN stopTimer = FALSE;

    WdfSpinLockAcquire(ctx->Lock);
    ULONGLONG now = KeQueryInterruptTime();
    if (ctx->Captured && now >= ctx->LeaseDeadline100ns) {
        RevokeCaptureLocked(ctx, FALSE, TRUE, FALSE, FALSE, &pending, &batch);
        hasPending = (pending != NULL);
        stopTimer = TRUE;
    }

    for (PKEYBOARD_INPUT_DATA cur = start; cur < end; cur++) {
        BOOLEAN emergency = FALSE;
        UpdateHeldKeyLocked(ctx, cur, &emergency);

        if (!ctx->Captured) {
            if (!passStart) {
                passStart = cur;
            }
            continue;
        }

        if (emergency) {
            RevokeCaptureLocked(ctx, TRUE, FALSE, FALSE, FALSE, &pending, &batch);
            hasPending = (pending != NULL);
            stopTimer = TRUE;
            continue;
        }

        INPUTSHARE_KERNEL_EVENT ev = {0};
        ev.kind = INPUTSHARE_EVENT_KEYBOARD;
        ev.flags = cur->Flags;
        ev.code = cur->MakeCode;
        if (!PushEventLocked(ctx, &ev)) {
            RevokeCaptureLocked(ctx, FALSE, FALSE, TRUE, FALSE, &pending, &batch);
            hasPending = (pending != NULL);
            stopTimer = TRUE;
            if (!passStart) {
                passStart = cur;
            }
        }
    }

    if (ctx->Captured && ctx->RingCount > 0 && !hasPending) {
        pending = PopPendingReadLocked(ctx->OwnerFile);
        if (pending) {
            DrainRingLocked(ctx, &batch);
            hasPending = TRUE;
        }
    }
    WdfSpinLockRelease(ctx->Lock);

    if (stopTimer) {
        WdfTimerStop(ctx->LeaseTimer, FALSE);
    }
    if (hasPending) {
        CompletePendingRead(pending, &batch, STATUS_SUCCESS);
    }

    if (passStart && passStart < end && ctx->UpperConnectData.ClassService) {
        ULONG passedConsumed = 0;
        (*(PSERVICE_CALLBACK_ROUTINE)ctx->UpperConnectData.ClassService)(
            ctx->UpperConnectData.ClassDeviceObject,
            passStart,
            end,
            &passedConsumed
        );
        ULONG skipped = (ULONG)(passStart - start);
        if (consumed) {
            *consumed = skipped + passedConsumed;
        }
    } else if (consumed) {
        *consumed = (ULONG)(end - start);
    }
}

static VOID FilterMouseServiceCallback(
    _In_ PVOID NormalContext,
    _In_ PVOID SystemArgument1,
    _In_ PVOID SystemArgument2,
    _Inout_ PVOID SystemArgument3
) {
    if (!NormalContext) {
        return;
    }
    WDFDEVICE device = WdfWdmDeviceGetWdfDeviceHandle((PDEVICE_OBJECT)NormalContext);
    PFILTER_DEVICE_CONTEXT ctx = FilterDeviceGetContext(device);
    PMOUSE_INPUT_DATA start = (PMOUSE_INPUT_DATA)SystemArgument1;
    PMOUSE_INPUT_DATA end = (PMOUSE_INPUT_DATA)SystemArgument2;
    PULONG consumed = (PULONG)SystemArgument3;

    if (!start || !end || end <= start) {
        if (ctx->UpperConnectData.ClassService) {
            (*(PSERVICE_CALLBACK_ROUTINE)ctx->UpperConnectData.ClassService)(
                ctx->UpperConnectData.ClassDeviceObject,
                SystemArgument1,
                SystemArgument2,
                SystemArgument3
            );
        }
        return;
    }

    PMOUSE_INPUT_DATA passStart = NULL;
    WDFREQUEST pending = NULL;
    INPUTSHARE_EVENT_BATCH batch;
    BOOLEAN hasPending = FALSE;
    BOOLEAN stopTimer = FALSE;

    WdfSpinLockAcquire(ctx->Lock);
    ULONGLONG now = KeQueryInterruptTime();
    if (ctx->Captured && now >= ctx->LeaseDeadline100ns) {
        RevokeCaptureLocked(ctx, FALSE, TRUE, FALSE, FALSE, &pending, &batch);
        hasPending = (pending != NULL);
        stopTimer = TRUE;
    }

    for (PMOUSE_INPUT_DATA cur = start; cur < end; cur++) {
        UpdateHeldButtonsLocked(ctx, cur);

        if (!ctx->Captured) {
            if (!passStart) {
                passStart = cur;
            }
            continue;
        }

        INPUTSHARE_KERNEL_EVENT ev = {0};
        ev.kind = INPUTSHARE_EVENT_MOUSE;
        ev.flags = cur->Flags;
        ev.button_flags = cur->ButtonFlags;
        ev.button_data = cur->ButtonData;
        ev.dx = (INT32)cur->LastX;
        ev.dy = (INT32)cur->LastY;
        if (!PushEventLocked(ctx, &ev)) {
            RevokeCaptureLocked(ctx, FALSE, FALSE, TRUE, FALSE, &pending, &batch);
            hasPending = (pending != NULL);
            stopTimer = TRUE;
            if (!passStart) {
                passStart = cur;
            }
        }
    }

    if (ctx->Captured && ctx->RingCount > 0 && !hasPending) {
        pending = PopPendingReadLocked(ctx->OwnerFile);
        if (pending) {
            DrainRingLocked(ctx, &batch);
            hasPending = TRUE;
        }
    }
    WdfSpinLockRelease(ctx->Lock);

    if (stopTimer) {
        WdfTimerStop(ctx->LeaseTimer, FALSE);
    }
    if (hasPending) {
        CompletePendingRead(pending, &batch, STATUS_SUCCESS);
    }

    if (passStart && passStart < end && ctx->UpperConnectData.ClassService) {
        ULONG passedConsumed = 0;
        (*(PSERVICE_CALLBACK_ROUTINE)ctx->UpperConnectData.ClassService)(
            ctx->UpperConnectData.ClassDeviceObject,
            passStart,
            end,
            &passedConsumed
        );
        ULONG skipped = (ULONG)(passStart - start);
        if (consumed) {
            *consumed = skipped + passedConsumed;
        }
    } else if (consumed) {
        *consumed = (ULONG)(end - start);
    }
}

VOID FilterEvtIoInternalDeviceControl(
    _In_ WDFQUEUE queue,
    _In_ WDFREQUEST request,
    _In_ size_t outputBufferLength,
    _In_ size_t inputBufferLength,
    _In_ ULONG ioControlCode
) {
    UNREFERENCED_PARAMETER(outputBufferLength);
    UNREFERENCED_PARAMETER(inputBufferLength);

    WDFDEVICE device = WdfIoQueueGetDevice(queue);
    PFILTER_DEVICE_CONTEXT ctx = FilterDeviceGetContext(device);

    if (ioControlCode == IOCTL_INTERNAL_KEYBOARD_CONNECT ||
        ioControlCode == IOCTL_INTERNAL_MOUSE_CONNECT) {
        PIRP irp = WdfRequestWdmGetIrp(request);
        PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(irp);
        if (irp->RequestorMode == KernelMode &&
            stack->Parameters.DeviceIoControl.InputBufferLength >= sizeof(CONNECT_DATA) &&
            stack->Parameters.DeviceIoControl.Type3InputBuffer != NULL) {
            PCONNECT_DATA connectData =
                (PCONNECT_DATA)stack->Parameters.DeviceIoControl.Type3InputBuffer;
            WdfSpinLockAcquire(ctx->Lock);
            if (!ctx->Connected) {
                ctx->UpperConnectData = *connectData;
                ctx->Kind = (ioControlCode == IOCTL_INTERNAL_KEYBOARD_CONNECT)
                    ? INPUTSHARE_KIND_KEYBOARD
                    : INPUTSHARE_KIND_MOUSE;
                ctx->Connected = TRUE;
                connectData->ClassDeviceObject = WdfDeviceWdmGetDeviceObject(device);
                connectData->ClassService = (ioControlCode == IOCTL_INTERNAL_KEYBOARD_CONNECT)
                    ? (PVOID)FilterKeyboardServiceCallback
                    : (PVOID)FilterMouseServiceCallback;
            }
            WdfSpinLockRelease(ctx->Lock);
        }
    } else if (ioControlCode == IOCTL_INTERNAL_KEYBOARD_DISCONNECT ||
               ioControlCode == IOCTL_INTERNAL_MOUSE_DISCONNECT) {
        WDFREQUEST pending = NULL;
        INPUTSHARE_EVENT_BATCH batch;
        WdfSpinLockAcquire(ctx->Lock);
        ctx->Connected = FALSE;
        RevokeCaptureLocked(ctx, FALSE, FALSE, FALSE, FALSE, &pending, &batch);
        WdfSpinLockRelease(ctx->Lock);
        WdfTimerStop(ctx->LeaseTimer, FALSE);
        if (pending) {
            CompletePendingRead(pending, &batch, STATUS_DEVICE_NOT_CONNECTED);
        }
    }

    WdfRequestFormatRequestUsingCurrentType(request);
    WDF_REQUEST_SEND_OPTIONS options;
    WDF_REQUEST_SEND_OPTIONS_INIT(&options, WDF_REQUEST_SEND_OPTION_SEND_AND_FORGET);
    if (!WdfRequestSend(request, WdfDeviceGetIoTarget(device), &options)) {
        WdfRequestComplete(request, WdfRequestGetStatus(request));
    }
}

VOID FilterEvtFileCreate(
    _In_ WDFDEVICE device,
    _In_ WDFREQUEST request,
    _In_ WDFFILEOBJECT fileObject
) {
    UNREFERENCED_PARAMETER(device);
    PIRP irp = WdfRequestWdmGetIrp(request);
    ULONG sessionId = 0;
    NTSTATUS sessStatus = IoGetRequestorSessionId(irp, &sessionId);
    ULONG activeSession = RtlGetActiveConsoleId();

    if (!NT_SUCCESS(sessStatus) || sessionId == 0 || activeSession == 0xFFFFFFFFu || sessionId != activeSession) {
        WdfRequestComplete(request, STATUS_ACCESS_DENIED);
        return;
    }

    PFILTER_FILE_CONTEXT fileCtx = FilterFileGetContext(fileObject);
    fileCtx->CapturedDevice = NULL;
    WdfRequestComplete(request, STATUS_SUCCESS);
}

VOID FilterEvtFileCleanup(_In_ WDFFILEOBJECT fileObject) {
    PFILTER_FILE_CONTEXT fileCtx = FilterFileGetContext(fileObject);
    if (!fileCtx) {
        return;
    }

    WdfWaitLockAcquire(g_GlobalLock, NULL);
    PFILTER_DEVICE_CONTEXT ctx = fileCtx->CapturedDevice;
    WDFREQUEST pending = NULL;
    INPUTSHARE_EVENT_BATCH batch;
    BOOLEAN hasPending = FALSE;
    if (IsDeviceInListLocked(ctx)) {
        WdfSpinLockAcquire(ctx->Lock);
        if (ctx->OwnerFile == fileObject) {
            RevokeCaptureLocked(ctx, FALSE, FALSE, FALSE, TRUE, &pending, &batch);
            hasPending = (pending != NULL);
        }
        WdfSpinLockRelease(ctx->Lock);
        WdfTimerStop(ctx->LeaseTimer, FALSE);
    }
    fileCtx->CapturedDevice = NULL;
    WdfWaitLockRelease(g_GlobalLock);

    if (hasPending) {
        CompletePendingRead(pending, &batch, STATUS_CANCELLED);
    }
}

VOID FilterEvtIoDeviceControl(
    _In_ WDFQUEUE queue,
    _In_ WDFREQUEST request,
    _In_ size_t outputBufferLength,
    _In_ size_t inputBufferLength,
    _In_ ULONG ioControlCode
) {
    UNREFERENCED_PARAMETER(queue);
    UNREFERENCED_PARAMETER(outputBufferLength);
    UNREFERENCED_PARAMETER(inputBufferLength);

    WDFFILEOBJECT fileObject = WdfRequestGetFileObject(request);
    PFILTER_FILE_CONTEXT fileCtx = fileObject ? FilterFileGetContext(fileObject) : NULL;
    if (!fileCtx) {
        WdfRequestComplete(request, STATUS_INVALID_HANDLE);
        return;
    }

    if (ioControlCode == IOCTL_INPUTSHARE_LIST_DEVICES) {
        PINPUTSHARE_FILTER_LIST outList = NULL;
        size_t outLen = 0;
        NTSTATUS status = WdfRequestRetrieveOutputBuffer(
            request,
            sizeof(INPUTSHARE_FILTER_LIST),
            &outList,
            &outLen
        );
        if (!NT_SUCCESS(status)) {
            WdfRequestComplete(request, status);
            return;
        }
        RtlZeroMemory(outList, sizeof(*outList));
        outList->version = INPUTSHARE_FILTER_VERSION;

        WdfWaitLockAcquire(g_GlobalLock, NULL);
        for (PLIST_ENTRY entry = g_DeviceList.Flink; entry != &g_DeviceList; entry = entry->Flink) {
            if (outList->count >= INPUTSHARE_FILTER_MAX_DEVS) {
                break;
            }
            PFILTER_DEVICE_CONTEXT ctx = CONTAINING_RECORD(entry, FILTER_DEVICE_CONTEXT, Link);
            WdfSpinLockAcquire(ctx->Lock);
            BOOLEAN ok = ctx->Connected && !ctx->Removed && ctx->Kind != 0;
            if (ok) {
                INPUTSHARE_FILTER_DEVICE *dst = &outList->devices[outList->count++];
                dst->kind = ctx->Kind;
                dst->captured = ctx->Captured ? 1u : 0u;
                RtlCopyMemory(dst->instance_id, ctx->InstanceId, sizeof(dst->instance_id));
            }
            WdfSpinLockRelease(ctx->Lock);
        }
        WdfWaitLockRelease(g_GlobalLock);
        WdfRequestCompleteWithInformation(request, STATUS_SUCCESS, sizeof(INPUTSHARE_FILTER_LIST));
        return;
    }

    if (ioControlCode == IOCTL_INPUTSHARE_CAPTURE) {
        PINPUTSHARE_CAPTURE_REQUEST reqBuf = NULL;
        size_t inLen = 0;
        NTSTATUS status = WdfRequestRetrieveInputBuffer(
            request,
            sizeof(INPUTSHARE_CAPTURE_REQUEST),
            &reqBuf,
            &inLen
        );
        if (!NT_SUCCESS(status) ||
            reqBuf->version != INPUTSHARE_FILTER_VERSION ||
            (reqBuf->kind != INPUTSHARE_KIND_KEYBOARD && reqBuf->kind != INPUTSHARE_KIND_MOUSE) ||
            !HasNullTerminator(reqBuf->instance_id, INPUTSHARE_FILTER_MAX_ID)) {
            WdfRequestComplete(request, NT_SUCCESS(status) ? STATUS_INVALID_PARAMETER : status);
            return;
        }

        WdfWaitLockAcquire(g_GlobalLock, NULL);
        if (IsDeviceInListLocked(fileCtx->CapturedDevice)) {
            WdfWaitLockRelease(g_GlobalLock);
            WdfRequestComplete(request, STATUS_DEVICE_BUSY);
            return;
        }
        fileCtx->CapturedDevice = NULL;

        PFILTER_DEVICE_CONTEXT target = NULL;
        for (PLIST_ENTRY entry = g_DeviceList.Flink; entry != &g_DeviceList; entry = entry->Flink) {
            PFILTER_DEVICE_CONTEXT ctx = CONTAINING_RECORD(entry, FILTER_DEVICE_CONTEXT, Link);
            if (ctx->Kind == reqBuf->kind && EqualInstanceId(ctx->InstanceId, reqBuf->instance_id)) {
                target = ctx;
                break;
            }
        }
        if (!target) {
            WdfWaitLockRelease(g_GlobalLock);
            WdfRequestComplete(request, STATUS_OBJECT_NAME_NOT_FOUND);
            return;
        }

        ULONGLONG lease100ns = ClampLease100ns(reqBuf->lease_ms);
        status = STATUS_SUCCESS;
        WdfSpinLockAcquire(target->Lock);
        if (!target->Connected || target->Removed) {
            status = STATUS_DEVICE_NOT_CONNECTED;
        } else if (target->Captured || target->OwnerFile != NULL) {
            status = STATUS_DEVICE_BUSY;
        } else if (target->HeldKeyCount != 0 || target->HeldButtons != 0) {
            status = STATUS_DEVICE_BUSY;
        } else {
            target->Captured = TRUE;
            target->EmergencyStopped = FALSE;
            target->LeaseExpired = FALSE;
            target->Overflowed = FALSE;
            target->OwnerFile = fileObject;
            target->LeaseDeadline100ns = KeQueryInterruptTime() + lease100ns;
            target->RingHead = 0;
            target->RingTail = 0;
            target->RingCount = 0;
            fileCtx->CapturedDevice = target;
        }
        WdfSpinLockRelease(target->Lock);

        if (NT_SUCCESS(status)) {
            WdfTimerStart(target->LeaseTimer, WDF_REL_TIMEOUT_IN_MS(100));
        }
        WdfWaitLockRelease(g_GlobalLock);
        WdfRequestComplete(request, status);
        return;
    }

    if (ioControlCode == IOCTL_INPUTSHARE_RENEW) {
        PINPUTSHARE_RENEW_REQUEST reqBuf = NULL;
        size_t inLen = 0;
        NTSTATUS status = WdfRequestRetrieveInputBuffer(
            request,
            sizeof(INPUTSHARE_RENEW_REQUEST),
            &reqBuf,
            &inLen
        );
        if (!NT_SUCCESS(status) || reqBuf->version != INPUTSHARE_FILTER_VERSION) {
            WdfRequestComplete(request, NT_SUCCESS(status) ? STATUS_INVALID_PARAMETER : status);
            return;
        }

        WdfWaitLockAcquire(g_GlobalLock, NULL);
        PFILTER_DEVICE_CONTEXT ctx = fileCtx->CapturedDevice;
        if (!IsDeviceInListLocked(ctx)) {
            fileCtx->CapturedDevice = NULL;
            WdfWaitLockRelease(g_GlobalLock);
            WdfRequestComplete(request, STATUS_DEVICE_NOT_CONNECTED);
            return;
        }
        ULONGLONG lease100ns = ClampLease100ns(reqBuf->lease_ms);
        WdfSpinLockAcquire(ctx->Lock);
        if (!ctx->Captured || ctx->OwnerFile != fileObject || ctx->Removed || !ctx->Connected) {
            status = STATUS_DEVICE_NOT_CONNECTED;
        } else {
            ctx->LeaseDeadline100ns = KeQueryInterruptTime() + lease100ns;
            status = STATUS_SUCCESS;
        }
        WdfSpinLockRelease(ctx->Lock);
        WdfWaitLockRelease(g_GlobalLock);
        WdfRequestComplete(request, status);
        return;
    }

    if (ioControlCode == IOCTL_INPUTSHARE_RELEASE) {
        WdfWaitLockAcquire(g_GlobalLock, NULL);
        PFILTER_DEVICE_CONTEXT ctx = fileCtx->CapturedDevice;
        WDFREQUEST pending = NULL;
        INPUTSHARE_EVENT_BATCH batch;
        BOOLEAN hasPending = FALSE;
        if (IsDeviceInListLocked(ctx)) {
            WdfSpinLockAcquire(ctx->Lock);
            if (ctx->OwnerFile == fileObject) {
                RevokeCaptureLocked(ctx, FALSE, FALSE, FALSE, TRUE, &pending, &batch);
                hasPending = (pending != NULL);
            }
            WdfSpinLockRelease(ctx->Lock);
            WdfTimerStop(ctx->LeaseTimer, FALSE);
        }
        fileCtx->CapturedDevice = NULL;
        WdfWaitLockRelease(g_GlobalLock);

        if (hasPending) {
            CompletePendingRead(pending, &batch, STATUS_CANCELLED);
        }
        WdfRequestComplete(request, STATUS_SUCCESS);
        return;
    }

    if (ioControlCode == IOCTL_INPUTSHARE_READ_EVENTS) {
        PVOID outBuf = NULL;
        size_t outLen = 0;
        NTSTATUS status = WdfRequestRetrieveOutputBuffer(
            request,
            sizeof(INPUTSHARE_EVENT_BATCH),
            &outBuf,
            &outLen
        );
        if (!NT_SUCCESS(status)) {
            WdfRequestComplete(request, status);
            return;
        }

        WdfWaitLockAcquire(g_GlobalLock, NULL);
        PFILTER_DEVICE_CONTEXT ctx = fileCtx->CapturedDevice;
        if (!IsDeviceInListLocked(ctx)) {
            fileCtx->CapturedDevice = NULL;
            WdfWaitLockRelease(g_GlobalLock);
            WdfRequestComplete(request, STATUS_DEVICE_NOT_CONNECTED);
            return;
        }

        INPUTSHARE_EVENT_BATCH batch;
        BOOLEAN completeNow = FALSE;
        BOOLEAN stopTimer = FALSE;
        NTSTATUS completeStatus = STATUS_SUCCESS;

        WdfSpinLockAcquire(ctx->Lock);
        if (ctx->OwnerFile != fileObject || !ctx->Connected || ctx->Removed) {
            completeNow = TRUE;
            completeStatus = STATUS_DEVICE_NOT_CONNECTED;
        } else if (!ctx->Captured) {
            DrainRingLocked(ctx, &batch);
            completeNow = TRUE;
        } else if (KeQueryInterruptTime() >= ctx->LeaseDeadline100ns) {
            ctx->Captured = FALSE;
            ctx->LeaseExpired = TRUE;
            ctx->LeaseDeadline100ns = 0;
            DrainRingLocked(ctx, &batch);
            batch.flags |= INPUTSHARE_BATCH_EXPIRED;
            stopTimer = TRUE;
            completeNow = TRUE;
        } else if (ctx->RingCount > 0) {
            DrainRingLocked(ctx, &batch);
            completeNow = TRUE;
        } else {
            status = WdfRequestForwardToIoQueue(request, g_ControlReadQueue);
            if (!NT_SUCCESS(status)) {
                completeNow = TRUE;
                completeStatus = status;
            }
        }
        WdfSpinLockRelease(ctx->Lock);
        if (stopTimer) {
            WdfTimerStop(ctx->LeaseTimer, FALSE);
        }
        WdfWaitLockRelease(g_GlobalLock);

        if (completeNow) {
            CompletePendingRead(request, &batch, completeStatus);
        }
        return;
    }

    WdfRequestComplete(request, STATUS_INVALID_DEVICE_REQUEST);
}

VOID FilterEvtControlCleanup(_In_ WDFOBJECT object) {
    UNREFERENCED_PARAMETER(object);
    g_ControlDevice = NULL;
    g_ControlReadQueue = NULL;
}

static NTSTATUS EnsureControlDeviceLocked(VOID) {
    if (g_ControlDevice != NULL) {
        return STATUS_SUCCESS;
    }
    DECLARE_CONST_UNICODE_STRING(sddl, L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;IU)");
    DECLARE_CONST_UNICODE_STRING(ntName, INPUTSHARE_FILTER_NT_NAME);
    DECLARE_CONST_UNICODE_STRING(symName, INPUTSHARE_FILTER_SYM_NAME);

    PWDFDEVICE_INIT init = WdfControlDeviceInitAllocate(g_Driver, &sddl);
    if (!init) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    WdfDeviceInitSetDeviceType(init, FILE_DEVICE_UNKNOWN);
    WdfDeviceInitSetExclusive(init, FALSE);

    NTSTATUS status = WdfDeviceInitAssignName(init, &ntName);
    if (!NT_SUCCESS(status)) {
        WdfDeviceInitFree(init);
        return status;
    }

    WDF_FILEOBJECT_CONFIG fileConfig;
    WDF_FILEOBJECT_CONFIG_INIT(&fileConfig, FilterEvtFileCreate, WDF_NO_EVENT_CALLBACK, FilterEvtFileCleanup);
    WDF_OBJECT_ATTRIBUTES fileAttrs;
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&fileAttrs, FILTER_FILE_CONTEXT);
    WdfDeviceInitSetFileObjectConfig(init, &fileConfig, &fileAttrs);

    WDF_OBJECT_ATTRIBUTES devAttrs;
    WDF_OBJECT_ATTRIBUTES_INIT(&devAttrs);
    devAttrs.EvtCleanupCallback = FilterEvtControlCleanup;

    WDFDEVICE control = NULL;
    status = WdfDeviceCreate(&init, &devAttrs, &control);
    if (!NT_SUCCESS(status)) {
        if (init) {
            WdfDeviceInitFree(init);
        }
        return status;
    }

    status = WdfDeviceCreateSymbolicLink(control, &symName);
    if (!NT_SUCCESS(status)) {
        WdfObjectDelete(control);
        return status;
    }

    WDF_IO_QUEUE_CONFIG ioConfig;
    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&ioConfig, WdfIoQueueDispatchParallel);
    ioConfig.EvtIoDeviceControl = FilterEvtIoDeviceControl;
    status = WdfIoQueueCreate(control, &ioConfig, WDF_NO_OBJECT_ATTRIBUTES, NULL);
    if (!NT_SUCCESS(status)) {
        WdfObjectDelete(control);
        return status;
    }

    WDF_IO_QUEUE_CONFIG readConfig;
    WDF_IO_QUEUE_CONFIG_INIT(&readConfig, WdfIoQueueDispatchManual);
    readConfig.PowerManaged = WdfFalse;
    WDFQUEUE readQueue = NULL;
    status = WdfIoQueueCreate(control, &readConfig, WDF_NO_OBJECT_ATTRIBUTES, &readQueue);
    if (!NT_SUCCESS(status)) {
        WdfObjectDelete(control);
        return status;
    }

    g_ControlDevice = control;
    g_ControlReadQueue = readQueue;
    WdfControlFinishInitializing(control);
    return STATUS_SUCCESS;
}

static VOID QueryInstanceId(
    _In_ WDFDEVICE device,
    _Out_writes_(INPUTSHARE_FILTER_MAX_ID) WCHAR *outId
) {
    RtlZeroMemory(outId, INPUTSHARE_FILTER_MAX_ID * sizeof(WCHAR));
    PDEVICE_OBJECT pdo = WdfDeviceWdmGetPhysicalDevice(device);
    if (!pdo) {
        return;
    }
    DEVPROPTYPE propType = 0;
    ULONG required = 0;
    NTSTATUS status = IoGetDevicePropertyData(
        pdo,
        &DEVPKEY_Device_InstanceId,
        LOCALE_NEUTRAL,
        0,
        (INPUTSHARE_FILTER_MAX_ID - 1u) * sizeof(WCHAR),
        outId,
        &required,
        &propType
    );
    if (!NT_SUCCESS(status) || propType != DEVPROP_TYPE_STRING) {
        RtlZeroMemory(outId, INPUTSHARE_FILTER_MAX_ID * sizeof(WCHAR));
    }
}

VOID FilterEvtDeviceCleanup(_In_ WDFOBJECT object) {
    PFILTER_DEVICE_CONTEXT ctx = FilterDeviceGetContext(object);
    WDFREQUEST pending = NULL;
    INPUTSHARE_EVENT_BATCH batch;
    BOOLEAN hasPending = FALSE;
    WDFDEVICE toDelete = NULL;

    WdfWaitLockAcquire(g_GlobalLock, NULL);
    WdfSpinLockAcquire(ctx->Lock);
    ctx->Removed = TRUE;
    if (ctx->Captured || ctx->OwnerFile != NULL) {
        RevokeCaptureLocked(ctx, FALSE, FALSE, FALSE, TRUE, &pending, &batch);
        hasPending = (pending != NULL);
    }
    WdfSpinLockRelease(ctx->Lock);

    if (ctx->LeaseTimer) {
        WdfTimerStop(ctx->LeaseTimer, TRUE);
    }

    if (ctx->Link.Flink != NULL && ctx->Link.Blink != NULL && !IsListEmpty(&ctx->Link)) {
        RemoveEntryList(&ctx->Link);
        InitializeListHead(&ctx->Link);
        if (g_DeviceCount > 0) {
            g_DeviceCount--;
        }
    }
    if (g_DeviceCount == 0 && g_ControlDevice != NULL) {
        toDelete = g_ControlDevice;
        g_ControlDevice = NULL;
        g_ControlReadQueue = NULL;
    }
    WdfWaitLockRelease(g_GlobalLock);

    if (hasPending) {
        CompletePendingRead(pending, &batch, STATUS_DEVICE_NOT_CONNECTED);
    }
    if (toDelete) {
        WdfObjectDelete(toDelete);
    }
}

NTSTATUS FilterEvtDeviceAdd(
    _In_ WDFDRIVER driver,
    _Inout_ PWDFDEVICE_INIT deviceInit
) {
    UNREFERENCED_PARAMETER(driver);
    WdfFdoInitSetFilter(deviceInit);

    WDF_OBJECT_ATTRIBUTES attrs;
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attrs, FILTER_DEVICE_CONTEXT);
    attrs.EvtCleanupCallback = FilterEvtDeviceCleanup;

    WDFDEVICE device = NULL;
    NTSTATUS status = WdfDeviceCreate(&deviceInit, &attrs, &device);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    PFILTER_DEVICE_CONTEXT ctx = FilterDeviceGetContext(device);
    RtlZeroMemory(ctx, sizeof(*ctx));
    ctx->Device = device;
    InitializeListHead(&ctx->Link);
    QueryInstanceId(device, ctx->InstanceId);

    WDF_OBJECT_ATTRIBUTES lockAttrs;
    WDF_OBJECT_ATTRIBUTES_INIT(&lockAttrs);
    lockAttrs.ParentObject = device;
    status = WdfSpinLockCreate(&lockAttrs, &ctx->Lock);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    WDF_TIMER_CONFIG timerConfig;
    WDF_TIMER_CONFIG_INIT_PERIODIC(&timerConfig, FilterEvtLeaseTimer, 100);
    WDF_OBJECT_ATTRIBUTES timerAttrs;
    WDF_OBJECT_ATTRIBUTES_INIT(&timerAttrs);
    timerAttrs.ParentObject = device;
    status = WdfTimerCreate(&timerConfig, &timerAttrs, &ctx->LeaseTimer);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    WDF_IO_QUEUE_CONFIG ioConfig;
    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&ioConfig, WdfIoQueueDispatchParallel);
    ioConfig.EvtIoInternalDeviceControl = FilterEvtIoInternalDeviceControl;
    status = WdfIoQueueCreate(device, &ioConfig, WDF_NO_OBJECT_ATTRIBUTES, NULL);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    WdfWaitLockAcquire(g_GlobalLock, NULL);
    InsertTailList(&g_DeviceList, &ctx->Link);
    g_DeviceCount++;
    status = EnsureControlDeviceLocked();
    if (!NT_SUCCESS(status)) {
        RemoveEntryList(&ctx->Link);
        InitializeListHead(&ctx->Link);
        g_DeviceCount--;
    }
    WdfWaitLockRelease(g_GlobalLock);
    return status;
}

VOID FilterEvtDriverUnload(_In_ WDFDRIVER driver) {
    UNREFERENCED_PARAMETER(driver);
    if (g_ControlDevice) {
        WdfObjectDelete(g_ControlDevice);
        g_ControlDevice = NULL;
        g_ControlReadQueue = NULL;
    }
}

NTSTATUS DriverEntry(
    _In_ PDRIVER_OBJECT driverObject,
    _In_ PUNICODE_STRING registryPath
) {
    InitializeListHead(&g_DeviceList);

    WDF_DRIVER_CONFIG config;
    WDF_DRIVER_CONFIG_INIT(&config, FilterEvtDeviceAdd);
    config.EvtDriverUnload = FilterEvtDriverUnload;

    WDF_OBJECT_ATTRIBUTES attrs;
    WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
    NTSTATUS status = WdfDriverCreate(driverObject, registryPath, &attrs, &config, &g_Driver);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    WDF_OBJECT_ATTRIBUTES lockAttrs;
    WDF_OBJECT_ATTRIBUTES_INIT(&lockAttrs);
    lockAttrs.ParentObject = g_Driver;
    status = WdfWaitLockCreate(&lockAttrs, &g_GlobalLock);
    return status;
}
