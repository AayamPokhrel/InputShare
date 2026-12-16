#include "inputshare_windows.h"
#include "inputshare_filter.h"
#include <initguid.h>
#include <setupapi.h>
#include <cfgmgr32.h>
#include <devpkey.h>
#include <devguid.h>
#include <hidsdi.h>
#include <hidpi.h>
#include <ntddkbd.h>
#include <ntddmou.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <wctype.h>

_Static_assert(sizeof(isw_device) == 1428, "Discovery ABI mismatch");

// Raw Input names are joined to present PnP interfaces. Raw Input alone misses
// precision touchpads (including devices represented by a zero raw handle).
typedef struct {
    WCHAR *path;
    DWORD kind;
} raw_device;

static int contains(const WCHAR *text, const WCHAR *needle) {
    size_t n = wcslen(needle);
    for (; *text; ++text) if (!_wcsnicmp(text, needle, n)) return 1;
    return 0;
}

static int utf8(char *out, size_t capacity, const WCHAR *text) {
    return WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text, -1,
                              out, (int)capacity, NULL, NULL) != 0;
}

static int utf8_name(char *out, size_t capacity, const WCHAR *text) {
    int bytes = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text, -1, NULL, 0, NULL, NULL);
    if (!bytes) return 0;
    char *encoded = malloc((size_t)bytes);
    if (!encoded) return 0;
    if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text, -1, encoded, bytes, NULL, NULL)) {
        free(encoded); return 0;
    }
    size_t n = (size_t)bytes - 1;
    if (n >= capacity) {
        n = capacity - 1;
        while (n && ((unsigned char)encoded[n] & 0xc0) == 0x80) --n;
    }
    memcpy(out, encoded, n);
    out[n] = 0;
    free(encoded);
    return 1;
}

static int property(DEVINST dev, const DEVPROPKEY *key, WCHAR *out, DWORD capacity) {
    DEVPROPTYPE type = 0;
    DWORD bytes = capacity * sizeof(WCHAR);
    memset(out, 0, bytes);
    if (CM_Get_DevNode_PropertyW(dev, key, &type, (BYTE *)out, &bytes, 0) != CR_SUCCESS ||
        !bytes || bytes % sizeof(WCHAR)) return 0;
    DWORD n = bytes / sizeof(WCHAR);
    if (n > capacity || out[n - 1]) return 0;
    return type == DEVPROP_TYPE_STRING ||
           (type == DEVPROP_TYPE_STRING_LIST && n >= 2 && !out[n - 2]);
}

static int virtual_device(const WCHAR *text) {
    return contains(text, L"INPUTSHARE") || contains(text, L"RDP_") ||
           contains(text, L"RDPBUS") || contains(text, L"TERMSRV") ||
           contains(text, L"REMOTE DESKTOP") || contains(text, L"VIRTUAL") ||
           contains(text, L"VMBUS") || contains(text, L"ROOT\\RDP");
}

static int generic_name(const WCHAR *text) {
    return !*text || !_wcsicmp(text, L"HID Keyboard Device") ||
           !_wcsicmp(text, L"HID-compliant mouse") ||
           !_wcsicmp(text, L"HID-compliant touch pad") ||
           !_wcsicmp(text, L"USB Input Device") ||
           !_wcsicmp(text, L"USB Composite Device") ||
           !_wcsicmp(text, L"I2C HID Device") ||
           !_wcsicmp(text, L"Bluetooth HID Device") ||
           !_wcsicmp(text, L"HID-compliant device");
}

static uint32_t usage_kind(USHORT page, USHORT usage) {
    if (page == 0x0d && usage == 0x05) return IS_TRACKPAD;
    if (page == 1 && usage == 6) return IS_KEYBOARD;
    if (page == 1 && usage == 2) return IS_MOUSE;
    return 0;
}

static int ignored_usage(USHORT page, USHORT usage) {
    if (page == 0x0d && (usage == 1 || usage == 2 || usage == 4)) return 1;
    if (page == 1 && (usage == 4 || usage == 5 || usage == 8)) return 2;
    return 0;
}

static uint32_t hid_kind(const WCHAR *path, DEVINST dev, int *ignored) {
    uint32_t kind = 0;
    if (ignored) *ignored = 0;
    HANDLE handle = CreateFileW(path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, 0, NULL);
    if (handle != INVALID_HANDLE_VALUE) {
        PHIDP_PREPARSED_DATA preparsed = NULL;
        if (HidD_GetPreparsedData(handle, &preparsed)) {
            HIDP_CAPS caps = {0};
            if (HidP_GetCaps(preparsed, &caps) == HIDP_STATUS_SUCCESS) {
                kind = usage_kind(caps.UsagePage, caps.Usage);
                if (ignored && !kind) *ignored = ignored_usage(caps.UsagePage, caps.Usage);
            }
            HidD_FreePreparsedData(preparsed);
        }
        CloseHandle(handle);
    }
    // Compatible IDs are also available when the HID metadata handle cannot
    // be opened. No report read, grab, hook or driver installation is involved.
    if (!kind) {
        WCHAR ids[4096];
        if (property(dev, &DEVPKEY_Device_CompatibleIds, ids, 4095)) {
            ids[4095] = 0;
            for (const WCHAR *id = ids; *id; id += wcslen(id) + 1) {
                if (contains(id, L"HID_DEVICE_UP:000D_U:0005")) return IS_TRACKPAD;
                if (contains(id, L"HID_DEVICE_UP:0001_U:0006")) kind = IS_KEYBOARD;
                if (contains(id, L"HID_DEVICE_UP:0001_U:0002")) kind = IS_MOUSE;
                if (ignored && !*ignored) {
                    if (contains(id, L"HID_DEVICE_UP:000D_U:0001") ||
                        contains(id, L"HID_DEVICE_UP:000D_U:0002") ||
                        contains(id, L"HID_DEVICE_UP:000D_U:0004")) *ignored = 1;
                    else if (contains(id, L"HID_DEVICE_UP:0001_U:0004") ||
                             contains(id, L"HID_DEVICE_UP:0001_U:0005") ||
                             contains(id, L"HID_DEVICE_UP:0001_U:0008")) *ignored = 2;
                }
            }
        }
    }
    return kind;
}

static DWORD raw_list(raw_device **out, UINT *out_count) {
    *out = NULL;
    *out_count = 0;
    // Devices can arrive during either sizing call; retry the snapshot, not a
    // fixed-size inventory that silently drops interfaces.
    for (unsigned attempt = 0; attempt < 8; ++attempt) {
        UINT count = 0;
        if (GetRawInputDeviceList(NULL, &count, sizeof(RAWINPUTDEVICELIST)) == (UINT)-1)
            return GetLastError();
        if (!count) return ERROR_SUCCESS;
        RAWINPUTDEVICELIST *list = calloc(count, sizeof *list);
        raw_device *devices = calloc(count, sizeof *devices);
        if (!list || !devices) { free(list); free(devices); return ERROR_NOT_ENOUGH_MEMORY; }
        UINT size = count;
        UINT n = GetRawInputDeviceList(list, &size, sizeof *list);
        if (n == (UINT)-1) {
            DWORD error = GetLastError();
            free(list); free(devices);
            if (error == ERROR_INSUFFICIENT_BUFFER) continue;
            return error;
        }
        UINT used = 0;
        for (UINT i = 0; i < n; ++i) {
            if (!list[i].hDevice) continue;
            UINT chars = 0;
            if (GetRawInputDeviceInfoW(list[i].hDevice, RIDI_DEVICENAME, NULL, &chars) == (UINT)-1 ||
                !chars || chars > 32768) continue;
            WCHAR *path = calloc((size_t)chars + 1, sizeof(WCHAR));
            if (!path) {
                for (UINT j = 0; j < used; ++j) free(devices[j].path);
                free(devices); free(list); return ERROR_NOT_ENOUGH_MEMORY;
            }
            if (GetRawInputDeviceInfoW(list[i].hDevice, RIDI_DEVICENAME, path, &chars) == (UINT)-1) {
                free(path); continue;
            }
            RID_DEVICE_INFO info = {0};
            info.cbSize = sizeof info;
            UINT bytes = sizeof info;
            if (GetRawInputDeviceInfoW(list[i].hDevice, RIDI_DEVICEINFO, &info, &bytes) == (UINT)-1) {
                free(path); continue;
            }
            raw_device *d = &devices[used++];
            d->path = path;
            d->kind = info.dwType == RIM_TYPEKEYBOARD ? IS_KEYBOARD :
                      info.dwType == RIM_TYPEMOUSE ? IS_MOUSE : 0;
            if (info.dwType == RIM_TYPEHID) {
                d->kind = usage_kind(info.hid.usUsagePage, info.hid.usUsage);
            }
        }
        free(list);
        *out = devices;
        *out_count = used;
        return ERROR_SUCCESS;
    }
    return ERROR_RETRY;
}

static uint32_t boot_protocol(DEVINST dev) {
    WCHAR ids[2049] = {0};
    if (!property(dev, &DEVPKEY_Device_CompatibleIds, ids, 2048)) return 0;
    for (const WCHAR *id = ids; *id; id += wcslen(id) + 1) {
        if (contains(id, L"Class_03&SubClass_01&Prot_01")) return IS_KEYBOARD;
        if (contains(id, L"Class_03&SubClass_01&Prot_02")) return IS_MOUSE;
    }
    return 0;
}

static int built_in(DEVINST dev) {
    DEVINST root;
    GUID computer, container;
    DEVPROPTYPE type;
    DWORD size = sizeof computer;
    if (CM_Locate_DevNodeW(&root, NULL, CM_LOCATE_DEVNODE_NORMAL) != CR_SUCCESS ||
        CM_Get_DevNode_PropertyW(root, &DEVPKEY_Device_ContainerId, &type, (BYTE *)&computer,
                                &size, 0) != CR_SUCCESS || type != DEVPROP_TYPE_GUID) return 0;
    size = sizeof container;
    return CM_Get_DevNode_PropertyW(dev, &DEVPKEY_Device_ContainerId, &type, (BYTE *)&container,
                                   &size, 0) == CR_SUCCESS && type == DEVPROP_TYPE_GUID &&
           IsEqualGUID(&computer, &container);
}

static int attachment(DEVINST dev, WCHAR *id, isw_device *out) {
    // Use the device instance (including its port or serial), never VID/PID
    // alone. A quick unplug/replug can reuse the same instance between scans.
    FILETIME arrival = {0};
    DEVPROPTYPE type;
    DWORD size = sizeof arrival;
    if (CM_Get_DevNode_PropertyW(dev, &DEVPKEY_Device_LastArrivalDate, &type,
                                (BYTE *)&arrival, &size, 0) != CR_SUCCESS ||
        type != DEVPROP_TYPE_FILETIME) ZeroMemory(&arrival, sizeof arrival);
    for (WCHAR *p = id; *p; ++p) *p = towlower(*p);
    int prefix = sprintf_s(out->token, sizeof out->token, "%08lx%08lx:",
                           arrival.dwHighDateTime, arrival.dwLowDateTime);
    return prefix > 0 && utf8(out->token + prefix, sizeof out->token - (size_t)prefix, id);
}

static int describe(const WCHAR *path, DEVINST leaf, uint32_t kind, isw_device *out) {
    WCHAR id[MAX_DEVICE_ID_LEN];
    WCHAR name[1024] = L"", value[1024];
    if (virtual_device(path)) return 0;
    if (CM_Get_Device_IDW(leaf, id, MAX_DEVICE_ID_LEN, 0) != CR_SUCCESS ||
        !utf8(out->instance_id, sizeof out->instance_id, id)) return 0;
    DEVINST dev = leaf;
    int name_score = 0;
    for (unsigned depth = 0; depth < 32; ++depth) {
        if (CM_Get_Device_IDW(dev, id, MAX_DEVICE_ID_LEN, 0) != CR_SUCCESS) break;
        if (virtual_device(id)) return 0;
        const DEVPROPKEY *keys[] = { &DEVPKEY_Device_FriendlyName,
            &DEVPKEY_Device_BusReportedDeviceDesc, &DEVPKEY_Device_DeviceDesc };
        for (unsigned i = 0; i < sizeof keys / sizeof keys[0]; ++i) {
            if (!property(dev, keys[i], value, 1024)) continue;
            if (virtual_device(value)) return 0;
            int score = generic_name(value) ? 1 : i == 1 ? 4 : i == 0 ? 3 : 2;
            if (score > name_score) {
                wcscpy_s(name, 1024, value);
                name_score = score;
            }
        }
        uint32_t bus = 0;
        if (!_wcsnicmp(id, L"USB\\", 4)) bus = IS_USB;
        else if (!_wcsnicmp(id, L"BTH", 3)) bus = IS_BLUETOOTH;
        else if (!_wcsnicmp(id, L"ACPI\\", 5) || !_wcsnicmp(id, L"I2C\\", 4) ||
                 !_wcsnicmp(id, L"SPI\\", 4)) bus = IS_INTERNAL;
        if (bus) {
            if (bus == IS_USB) {
                out->boot_kind = boot_protocol(dev);
                // Composite interfaces share a USB parent. Stop there, before
                // reaching the hub, which may have several identical devices.
                if (contains(id, L"&MI_")) {
                    DEVINST parent;
                    WCHAR composite[MAX_DEVICE_ID_LEN];
                    if (CM_Get_Parent(&parent, dev, 0) == CR_SUCCESS &&
                        CM_Get_Device_IDW(parent, composite, MAX_DEVICE_ID_LEN, 0) == CR_SUCCESS &&
                        !_wcsnicmp(composite, L"USB\\VID_", 8)) {
                        dev = parent;
                        wcscpy_s(id, MAX_DEVICE_ID_LEN, composite);
                    }
                }
                if (built_in(dev)) {
                    bus = IS_INTERNAL;
                    out->internal_usb = 1;
                }
            }
            out->bus = bus;
            if (!attachment(dev, id, out)) return 0;
            break;
        }
        DEVINST parent;
        if (CM_Get_Parent(&parent, dev, 0) != CR_SUCCESS) break;
        dev = parent;
    }
    if (!out->bus) return 0; // Root-enumerated/software HID is not a physical source.
    if (!*name) wcscpy_s(name, 1024, kind == IS_KEYBOARD ? L"Keyboard" :
                                  kind == IS_TRACKPAD ? L"Trackpad" : L"Mouse");
    if (!utf8_name(out->name, sizeof out->name, name)) return 0;
    out->kind = kind;
    return 1;
}

typedef struct {
    char token[640];
    int mask;
} ignored_token;

static void record_ignored(ignored_token *ignored, uint32_t *ignored_count, uint32_t capacity,
                           const WCHAR *path, DEVINST dev, int mask) {
    if (!mask) return;
    isw_device dummy = {0};
    if (!describe(path, dev, IS_MOUSE, &dummy)) return;
    for (uint32_t i = 0; i < *ignored_count; ++i) {
        if (!strcmp(ignored[i].token, dummy.token)) {
            ignored[i].mask |= mask;
            return;
        }
    }
    if (*ignored_count < capacity) {
        strcpy_s(ignored[*ignored_count].token, sizeof ignored[*ignored_count].token, dummy.token);
        ignored[(*ignored_count)++].mask = mask;
    }
}

static void filter_ignored(isw_device *nodes, uint32_t *count,
                           const ignored_token *ignored, uint32_t ignored_count) {
    if (!ignored_count || !*count) return;
    uint32_t kept = 0;
    for (uint32_t i = 0; i < *count; ++i) {
        int mask = 0;
        for (uint32_t j = 0; j < ignored_count; ++j) {
            if (!strcmp(nodes[i].token, ignored[j].token)) {
                mask = ignored[j].mask;
                break;
            }
        }
        int drop_digitizer = (mask & 1) && nodes[i].kind != IS_TRACKPAD &&
                             (nodes[i].kind == IS_MOUSE || !nodes[i].boot_kind);
        int drop_controller = (mask & 2) && nodes[i].kind != IS_TRACKPAD && !nodes[i].boot_kind;
        if (!drop_digitizer && !drop_controller) nodes[kept++] = nodes[i];
    }
    *count = kept;
}

static DWORD interfaces(const GUID *guid, uint32_t class_kind, const raw_device *raw,
                        UINT raw_count, isw_device *nodes, uint32_t capacity, uint32_t *count,
                        ignored_token *ignored, uint32_t *ignored_count) {
    HDEVINFO set = SetupDiGetClassDevsW(guid, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    if (set == INVALID_HANDLE_VALUE) return GetLastError();
    DWORD error = ERROR_SUCCESS;
    for (DWORD index = 0;; ++index) {
        SP_DEVICE_INTERFACE_DATA interface = {0};
        interface.cbSize = sizeof interface;
        if (!SetupDiEnumDeviceInterfaces(set, NULL, guid, index, &interface)) {
            error = GetLastError();
            if (error == ERROR_NO_MORE_ITEMS) error = ERROR_SUCCESS;
            break;
        }
        DWORD bytes = 0;
        SetupDiGetDeviceInterfaceDetailW(set, &interface, NULL, 0, &bytes, NULL);
        if (!bytes) continue;
        SP_DEVICE_INTERFACE_DETAIL_DATA_W *detail = calloc(1, bytes);
        if (!detail) { error = ERROR_NOT_ENOUGH_MEMORY; break; }
        detail->cbSize = sizeof *detail;
        SP_DEVINFO_DATA info = {0};
        info.cbSize = sizeof info;
        if (SetupDiGetDeviceInterfaceDetailW(set, &interface, detail, bytes, NULL, &info)) {
            uint32_t kind = class_kind;
            int ignored_mask = 0;
            uint32_t hid = hid_kind(detail->DevicePath, info.DevInst, &ignored_mask);
            if (ignored && ignored_mask) {
                record_ignored(ignored, ignored_count, capacity,
                               detail->DevicePath, info.DevInst, ignored_mask);
            }
            if (hid) kind = hid;
            for (UINT i = 0; i < raw_count; ++i)
                if (!_wcsicmp(raw[i].path, detail->DevicePath) && raw[i].kind && !hid)
                    kind = raw[i].kind;
            isw_device node = {0};
            if (!ignored_mask && kind && describe(detail->DevicePath, info.DevInst, kind, &node)) {
                if (*count == capacity) { free(detail); error = ERROR_MORE_DATA; break; }
                nodes[(*count)++] = node;
            }
        }
        free(detail);
    }
    SetupDiDestroyDeviceInfoList(set);
    return error;
}

static void mark_driver_devices(isw_device *nodes, uint32_t count) {
    if (!count) return;
    HANDLE handle = CreateFileW(INPUTSHARE_FILTER_DOS_NAME, GENERIC_READ,
                                FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (handle == INVALID_HANDLE_VALUE) return;
    INPUTSHARE_FILTER_LIST *list = calloc(1, sizeof *list);
    if (list) {
        DWORD bytes = 0;
        if (DeviceIoControl(handle, IOCTL_INPUTSHARE_LIST_DEVICES, NULL, 0,
                            list, sizeof *list, &bytes, NULL) &&
            bytes >= sizeof(UINT32) * 2 &&
            list->version == INPUTSHARE_FILTER_VERSION) {
            uint32_t n = list->count;
            if (n > INPUTSHARE_FILTER_MAX_DEVS) n = INPUTSHARE_FILTER_MAX_DEVS;
            for (uint32_t i = 0; i < count; ++i) {
                if (nodes[i].kind != IS_KEYBOARD && nodes[i].kind != IS_MOUSE) continue;
                WCHAR wide[INPUTSHARE_FILTER_MAX_ID] = {0};
                if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, nodes[i].instance_id, -1,
                                         wide, INPUTSHARE_FILTER_MAX_ID)) continue;
                for (uint32_t j = 0; j < n; ++j) {
                    if (list->devices[j].kind == nodes[i].kind &&
                        !_wcsicmp(wide, list->devices[j].instance_id)) {
                        nodes[i].driver_available = 1;
                        break;
                    }
                }
            }
        }
        free(list);
    }
    CloseHandle(handle);
}

DWORD isw_enumerate(isw_device *nodes, uint32_t capacity, uint32_t *count) {
    if (!nodes || !count || !capacity) return ERROR_INVALID_PARAMETER;
    *count = 0;
    raw_device *raw = NULL;
    UINT raw_count = 0;
    DWORD error = raw_list(&raw, &raw_count);
    if (error) return error;
    GUID hid;
    HidD_GetHidGuid(&hid);
    ignored_token *ignored = calloc(capacity, sizeof *ignored);
    uint32_t ignored_count = 0;
    if (!ignored) {
        error = ERROR_NOT_ENOUGH_MEMORY;
    } else {
        error = interfaces(&hid, 0, raw, raw_count, nodes, capacity, count,
                           ignored, &ignored_count);
        if (!error) error = interfaces(&GUID_DEVINTERFACE_KEYBOARD, IS_KEYBOARD,
                                       raw, raw_count, nodes, capacity, count,
                                       ignored, &ignored_count);
        if (!error) error = interfaces(&GUID_DEVINTERFACE_MOUSE, IS_MOUSE,
                                       raw, raw_count, nodes, capacity, count,
                                       ignored, &ignored_count);
        if (!error) filter_ignored(nodes, count, ignored, ignored_count);
        if (!error) mark_driver_devices(nodes, *count);
        free(ignored);
    }
    for (UINT i = 0; i < raw_count; ++i) free(raw[i].path);
    free(raw);
    return error;
}
