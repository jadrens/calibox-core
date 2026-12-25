/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Self-contained x64 WDK NDIS 6 + WFP kernel-mode ABI definitions for MinGW-w64.
 * All critical struct sizes and offsets are verified with _Static_assert().
 */
#ifndef CBCC_WIN_WFP_SHIM_H
#define CBCC_WIN_WFP_SHIM_H

#ifndef POOL_TAGGING
#define POOL_TAGGING 1
#endif

#include <ddk/ntddk.h>
#include <stddef.h>
#include <stdint.h>

/* Windows address family constants for WFP APIs */
#define WIN_AF_INET  2
#define WIN_AF_INET6 23

typedef UINT16 ADDRESS_FAMILY;
typedef UINT32 IF_INDEX;
typedef UINT32 COMPARTMENT_ID;
typedef PVOID NDIS_HANDLE;
typedef NTSTATUS NDIS_STATUS;

#define UNSPECIFIED_COMPARTMENT_ID ((COMPARTMENT_ID)0)
#define NDIS_STATUS_SUCCESS        ((NDIS_STATUS)0x00000000L)

/* ----------------------------------------------------- NDIS 6 NBL / NB ---- */

typedef struct _NDIS_OBJECT_HEADER {
	UCHAR Type;
	UCHAR Revision;
	USHORT Size;
} NDIS_OBJECT_HEADER, *PNDIS_OBJECT_HEADER;

#define NDIS_OBJECT_TYPE_DEFAULT 0x80
#define NDIS_PROTOCOL_ID_DEFAULT 0x00
#define NET_BUFFER_LIST_POOL_PARAMETERS_REVISION_1 1

typedef struct _NET_BUFFER_LIST_POOL_PARAMETERS {
	NDIS_OBJECT_HEADER Header;
	UCHAR ProtocolId;
	BOOLEAN fAllocateNetBuffer;
	USHORT ContextSize;
	ULONG PoolTag;
	ULONG DataSize;
	ULONG Flags;
} NET_BUFFER_LIST_POOL_PARAMETERS, *PNET_BUFFER_LIST_POOL_PARAMETERS;

#define NDIS_SIZEOF_NET_BUFFER_LIST_POOL_PARAMETERS_REVISION_1 \
	((USHORT)(__builtin_offsetof(NET_BUFFER_LIST_POOL_PARAMETERS, DataSize) + sizeof(ULONG)))

_Static_assert(NDIS_SIZEOF_NET_BUFFER_LIST_POOL_PARAMETERS_REVISION_1 == 16,
	       "NET_BUFFER_LIST_POOL_PARAMETERS rev 1 size mismatch");

typedef struct _NET_BUFFER NET_BUFFER, *PNET_BUFFER;
typedef struct _NET_BUFFER_LIST NET_BUFFER_LIST, *PNET_BUFFER_LIST;

typedef struct _NET_BUFFER_DATA {
	PNET_BUFFER Next;
	PMDL CurrentMdl;
	ULONG CurrentMdlOffset;
	ULONG Pad0;
	union {
		ULONG DataLength;
		SIZE_T stDataLength;
	} NbDataLength;
	PMDL MdlChain;
	ULONG DataOffset;
	ULONG Pad1;
} NET_BUFFER_DATA, *PNET_BUFFER_DATA;

struct _NET_BUFFER {
	NET_BUFFER_DATA NetBufferData;
	USHORT ChecksumBias;
	USHORT Reserved;
	ULONG Pad2;
	NDIS_HANDLE NdisPoolHandle;
};

_Static_assert(__builtin_offsetof(NET_BUFFER, NetBufferData.Next) == 0x00, "NB.Next");
_Static_assert(__builtin_offsetof(NET_BUFFER, NetBufferData.CurrentMdl) == 0x08, "NB.CurrentMdl");
_Static_assert(__builtin_offsetof(NET_BUFFER, NetBufferData.CurrentMdlOffset) == 0x10, "NB.CurrentMdlOffset");
_Static_assert(__builtin_offsetof(NET_BUFFER, NetBufferData.NbDataLength.DataLength) == 0x18, "NB.DataLength");
_Static_assert(__builtin_offsetof(NET_BUFFER, NetBufferData.MdlChain) == 0x20, "NB.MdlChain");
_Static_assert(__builtin_offsetof(NET_BUFFER, NetBufferData.DataOffset) == 0x28, "NB.DataOffset");

typedef struct _NET_BUFFER_LIST_DATA {
	PNET_BUFFER_LIST Next;
	PNET_BUFFER FirstNetBuffer;
} NET_BUFFER_LIST_DATA, *PNET_BUFFER_LIST_DATA;

struct _NET_BUFFER_LIST {
	NET_BUFFER_LIST_DATA NetBufferListData;
	PVOID Context;
	PNET_BUFFER_LIST ParentNetBufferList;
	NDIS_HANDLE NdisPoolHandle;
};

_Static_assert(__builtin_offsetof(NET_BUFFER_LIST, NetBufferListData.Next) == 0x00, "NBL.Next");
_Static_assert(__builtin_offsetof(NET_BUFFER_LIST, NetBufferListData.FirstNetBuffer) == 0x08, "NBL.FirstNetBuffer");

#define NET_BUFFER_LIST_NEXT_NBL(nbl)       ((nbl)->NetBufferListData.Next)
#define NET_BUFFER_LIST_FIRST_NB(nbl)       ((nbl)->NetBufferListData.FirstNetBuffer)
#define NET_BUFFER_NEXT_NB(nb)              ((nb)->NetBufferData.Next)
#define NET_BUFFER_DATA_LENGTH(nb)          ((nb)->NetBufferData.NbDataLength.DataLength)
#define NET_BUFFER_DATA_OFFSET(nb)          ((nb)->NetBufferData.DataOffset)
#define NET_BUFFER_CURRENT_MDL(nb)          ((nb)->NetBufferData.CurrentMdl)
#define NET_BUFFER_CURRENT_MDL_OFFSET(nb)   ((nb)->NetBufferData.CurrentMdlOffset)

NTKERNELAPI BOOLEAN NTAPI SeTokenIsAdmin(PACCESS_TOKEN Token);

DECLSPEC_IMPORT NDIS_HANDLE NTAPI NdisAllocateNetBufferListPool(
	NDIS_HANDLE NdisHandle,
	PNET_BUFFER_LIST_POOL_PARAMETERS Parameters);

DECLSPEC_IMPORT VOID NTAPI NdisFreeNetBufferListPool(NDIS_HANDLE PoolHandle);

DECLSPEC_IMPORT PVOID NTAPI NdisGetDataBuffer(
	PNET_BUFFER NetBuffer,
	ULONG BytesNeeded,
	PVOID Storage,
	UINT32 AlignMultiple,
	UINT32 AlignOffset);

NTKERNELAPI ULONG NTAPI RtlRandomEx(PULONG Seed);

DECLSPEC_IMPORT NDIS_STATUS NTAPI NdisRetreatNetBufferDataStart(
	PNET_BUFFER NetBuffer,
	ULONG DataOffsetDelta,
	ULONG DataBackFill,
	PVOID AllocateMdlHandler);

DECLSPEC_IMPORT VOID NTAPI NdisAdvanceNetBufferDataStart(
	PNET_BUFFER NetBuffer,
	ULONG DataOffsetDelta,
	BOOLEAN FreeMdl,
	PVOID FreeMdlHandler);

/* ----------------------------------------------------- WFP Core Types ---- */

#define FWP_ACTION_FLAG_TERMINATING     0x00001000U
#define FWP_ACTION_FLAG_NON_TERMINATING 0x00002000U
#define FWP_ACTION_FLAG_CALLOUT         0x00004000U

#define FWP_ACTION_BLOCK                (0x1U | FWP_ACTION_FLAG_TERMINATING)
#define FWP_ACTION_PERMIT               (0x2U | FWP_ACTION_FLAG_TERMINATING)
#define FWP_ACTION_CALLOUT_TERMINATING  (0x3U | FWP_ACTION_FLAG_CALLOUT | FWP_ACTION_FLAG_TERMINATING)
#define FWP_ACTION_CALLOUT_UNKNOWN      (0x5U | FWP_ACTION_FLAG_CALLOUT)

#define FWP_CONDITION_FLAG_IS_LOOPBACK        0x00000001U
#define FWP_CONDITION_FLAG_IS_IPSEC_SECURED   0x00000002U
#define FWP_CONDITION_FLAG_IS_FRAGMENT        0x00000020U
#define FWP_CONDITION_FLAG_IS_FRAGMENT_GROUP  0x00000040U

#define FWPM_SESSION_FLAG_DYNAMIC 0x00000001U
#define FWPM_FILTER_FLAG_NONE     0x00000000U

#define FWPS_RIGHT_ACTION_WRITE         0x00000001U
#define FWPS_CLASSIFY_OUT_FLAG_ABSORB   0x00000001U
#define FWPS_INJECTION_TYPE_STREAM      0x00000001U
#define FWPS_INJECTION_TYPE_TRANSPORT   0x00000002U
#define FWPS_INJECTION_TYPE_NETWORK     0x00000004U
#define FWPS_INJECTION_TYPE_FORWARD     0x00000008U

#define FWPS_METADATA_FIELD_DISCARD_REASON            0x00000001U
#define FWPS_METADATA_FIELD_FLOW_HANDLE               0x00000002U
#define FWPS_METADATA_FIELD_IP_HEADER_SIZE            0x00000004U
#define FWPS_METADATA_FIELD_PROCESS_PATH              0x00000008U
#define FWPS_METADATA_FIELD_TOKEN                     0x00000010U
#define FWPS_METADATA_FIELD_PROCESS_ID                0x00000020U
#define FWPS_METADATA_FIELD_SYSTEM_FLAGS              0x00000040U
#define FWPS_METADATA_FIELD_RESERVED                  0x00000080U
#define FWPS_METADATA_FIELD_SOURCE_INTERFACE_INDEX    0x00000100U
#define FWPS_METADATA_FIELD_DESTINATION_INTERFACE_INDEX 0x00000200U
#define FWPS_METADATA_FIELD_TRANSPORT_HEADER_SIZE     0x00000400U
#define FWPS_METADATA_FIELD_COMPARTMENT_ID            0x00000800U

/* Fixed-value field indices for INBOUND / OUTBOUND IPPACKET layers.
 * NOTE the order difference between INBOUND (1=REMOTE, 2=LOCAL_TYPE)
 * and OUTBOUND (1=LOCAL_TYPE, 2=REMOTE)! */
enum {
	FWPS_FIELD_INBOUND_IPPACKET_V4_IP_LOCAL_ADDRESS = 0,
	FWPS_FIELD_INBOUND_IPPACKET_V4_IP_REMOTE_ADDRESS = 1,
	FWPS_FIELD_INBOUND_IPPACKET_V4_IP_LOCAL_ADDRESS_TYPE = 2,
	FWPS_FIELD_INBOUND_IPPACKET_V4_IP_LOCAL_INTERFACE = 3,
	FWPS_FIELD_INBOUND_IPPACKET_V4_INTERFACE_INDEX = 4,
	FWPS_FIELD_INBOUND_IPPACKET_V4_SUB_INTERFACE_INDEX = 5,
	FWPS_FIELD_INBOUND_IPPACKET_V4_FLAGS = 6,
};

enum {
	FWPS_FIELD_OUTBOUND_IPPACKET_V4_IP_LOCAL_ADDRESS = 0,
	FWPS_FIELD_OUTBOUND_IPPACKET_V4_IP_LOCAL_ADDRESS_TYPE = 1,
	FWPS_FIELD_OUTBOUND_IPPACKET_V4_IP_REMOTE_ADDRESS = 2,
	FWPS_FIELD_OUTBOUND_IPPACKET_V4_IP_LOCAL_INTERFACE = 3,
	FWPS_FIELD_OUTBOUND_IPPACKET_V4_INTERFACE_INDEX = 4,
	FWPS_FIELD_OUTBOUND_IPPACKET_V4_SUB_INTERFACE_INDEX = 5,
	FWPS_FIELD_OUTBOUND_IPPACKET_V4_FLAGS = 6,
};

typedef UINT32 FWP_ACTION_TYPE;

typedef enum _FWP_DATA_TYPE {
	FWP_EMPTY = 0,
	FWP_UINT8 = 1,
	FWP_UINT16 = 2,
	FWP_UINT32 = 3,
	FWP_UINT64 = 4,
	FWP_BYTE_ARRAY16_TYPE = 11,
	FWP_BYTE_BLOB_TYPE = 12,
} FWP_DATA_TYPE;

typedef enum _FWP_MATCH_TYPE {
	FWP_MATCH_EQUAL = 0,
} FWP_MATCH_TYPE;

typedef struct _FWP_BYTE_ARRAY16 {
	UINT8 byteArray16[16];
} FWP_BYTE_ARRAY16;

typedef struct _FWP_BYTE_BLOB {
	UINT32 size;
	UINT8 *data;
} FWP_BYTE_BLOB;

typedef struct _FWP_VALUE0 {
	FWP_DATA_TYPE type;
	union {
		UINT8 uint8;
		UINT16 uint16;
		UINT32 uint32;
		UINT64 *uint64;
		FWP_BYTE_ARRAY16 *byteArray16;
		FWP_BYTE_BLOB *byteBlob;
		PVOID ptr;
	};
} FWP_VALUE0;

typedef struct _FWP_CONDITION_VALUE0 {
	FWP_DATA_TYPE type;
	union {
		UINT8 uint8;
		UINT16 uint16;
		UINT32 uint32;
		UINT64 *uint64;
		FWP_BYTE_ARRAY16 *byteArray16;
		FWP_BYTE_BLOB *byteBlob;
		PVOID ptr;
	};
} FWP_CONDITION_VALUE0;

typedef struct _FWPM_DISPLAY_DATA0 {
	wchar_t *name;
	wchar_t *description;
} FWPM_DISPLAY_DATA0;

typedef struct _FWPM_ACTION0 {
	FWP_ACTION_TYPE type;
	union {
		GUID filterType;
		GUID calloutKey;
	};
} FWPM_ACTION0;

typedef struct _FWPM_SESSION0 {
	GUID sessionKey;
	FWPM_DISPLAY_DATA0 displayData;
	UINT32 flags;
	UINT32 txnWaitTimeoutInMSec;
	UINT32 processId;
	PVOID sid;
	wchar_t *username;
	INT32 kernelMode;
} FWPM_SESSION0;

typedef struct _FWPM_SUBLAYER0 {
	GUID subLayerKey;
	FWPM_DISPLAY_DATA0 displayData;
	UINT16 flags;
	GUID *providerKey;
	FWP_BYTE_BLOB providerData;
	UINT16 weight;
} FWPM_SUBLAYER0;

typedef struct _FWPM_CALLOUT0 {
	GUID calloutKey;
	FWPM_DISPLAY_DATA0 displayData;
	UINT32 flags;
	GUID *providerKey;
	FWP_BYTE_BLOB providerData;
	GUID applicableLayer;
	UINT32 calloutId;
} FWPM_CALLOUT0;

typedef struct _FWPM_FILTER_CONDITION0 {
	GUID fieldKey;
	FWP_MATCH_TYPE matchType;
	FWP_CONDITION_VALUE0 conditionValue;
} FWPM_FILTER_CONDITION0;

typedef struct _FWPM_FILTER0 {
	GUID filterKey;
	FWPM_DISPLAY_DATA0 displayData;
	UINT32 flags;
	GUID *providerKey;
	FWP_BYTE_BLOB providerData;
	GUID layerKey;
	GUID subLayerKey;
	FWP_VALUE0 weight;
	UINT32 numFilterConditions;
	FWPM_FILTER_CONDITION0 *filterCondition;
	FWPM_ACTION0 action;
	union {
		UINT64 rawContext;
		GUID providerContextKey;
	};
	GUID *reserved;
	UINT64 filterId;
	FWP_VALUE0 effectiveWeight;
} FWPM_FILTER0;

/* Cross-checked against MinGW official <fwptypes.h> / <fwpmtypes.h> x64 ABI */
_Static_assert(sizeof(FWP_BYTE_BLOB) == 16, "FWP_BYTE_BLOB size");
_Static_assert(sizeof(FWP_VALUE0) == 16, "FWP_VALUE0 size");
_Static_assert(sizeof(FWPM_ACTION0) == 20, "FWPM_ACTION0 size");
_Static_assert(sizeof(FWPM_SESSION0) == 72, "FWPM_SESSION0 size");
_Static_assert(__builtin_offsetof(FWPM_SESSION0, flags) == 32, "FWPM_SESSION0.flags");
_Static_assert(__builtin_offsetof(FWPM_SESSION0, kernelMode) == 64, "FWPM_SESSION0.kernelMode");
_Static_assert(sizeof(FWPM_SUBLAYER0) == 72, "FWPM_SUBLAYER0 size");
_Static_assert(__builtin_offsetof(FWPM_SUBLAYER0, weight) == 64, "FWPM_SUBLAYER0.weight");
_Static_assert(sizeof(FWPM_CALLOUT0) == 88, "FWPM_CALLOUT0 size");
_Static_assert(__builtin_offsetof(FWPM_CALLOUT0, applicableLayer) == 64, "FWPM_CALLOUT0.applicableLayer");
_Static_assert(__builtin_offsetof(FWPM_CALLOUT0, calloutId) == 80, "FWPM_CALLOUT0.calloutId");
_Static_assert(sizeof(FWPM_FILTER0) == 200, "FWPM_FILTER0 size");
_Static_assert(__builtin_offsetof(FWPM_FILTER0, action) == 128, "FWPM_FILTER0.action");
_Static_assert(__builtin_offsetof(FWPM_FILTER0, rawContext) == 152, "FWPM_FILTER0.rawContext");
_Static_assert(__builtin_offsetof(FWPM_FILTER0, filterId) == 176, "FWPM_FILTER0.filterId");
_Static_assert(__builtin_offsetof(FWPM_FILTER0, effectiveWeight) == 184, "FWPM_FILTER0.effectiveWeight");

/* ----------------------------------------------------- FWPS Callout ABI ---- */

typedef struct _FWPS_INCOMING_VALUE0 {
	FWP_VALUE0 value;
} FWPS_INCOMING_VALUE0;

typedef struct _FWPS_INCOMING_VALUES0 {
	UINT16 layerId;
	UINT32 valueCount;
	FWPS_INCOMING_VALUE0 *incomingValue;
} FWPS_INCOMING_VALUES0;

typedef struct _FWPS_DISCARD_METADATA0 {
	UINT32 discardModule;
	UINT32 discardReason;
	UINT64 filterId;
} FWPS_DISCARD_METADATA0;

typedef struct _FWPS_INCOMING_METADATA_VALUES0 {
	UINT32 currentMetadataValues;
	UINT32 flags;
	UINT64 reserved;
	FWPS_DISCARD_METADATA0 discardMetadata;
	UINT64 flowHandle;
	UINT32 ipHeaderSize;
	UINT32 transportHeaderSize;
	FWP_BYTE_BLOB *processPath;
	UINT64 token;
	UINT64 processId;
	UINT32 sourceInterfaceIndex;
	UINT32 destinationInterfaceIndex;
	ULONG compartmentId;
} FWPS_INCOMING_METADATA_VALUES0;

typedef struct _FWPS_FILTER0 {
	UINT64 filterId;
	FWP_VALUE0 weight;
	UINT16 subLayerWeight;
	UINT16 context;
	UINT32 numFilterConditions;
	PVOID filterCondition;
	FWPM_ACTION0 action;
	UINT64 providerContext;
	UINT32 flags;
} FWPS_FILTER0;

typedef struct _FWPS_CLASSIFY_OUT0 {
	FWP_ACTION_TYPE actionType;
	UINT64 outContext;
	UINT64 filterId;
	UINT32 rights;
	UINT32 flags;
} FWPS_CLASSIFY_OUT0;

typedef enum _FWPS_CALLOUT_NOTIFY_TYPE {
	FWPS_CALLOUT_NOTIFY_ADD_FILTER = 0,
	FWPS_CALLOUT_NOTIFY_DELETE_FILTER = 1,
	FWPS_CALLOUT_NOTIFY_ADD_FILTER_POST_COMMIT = 2,
} FWPS_CALLOUT_NOTIFY_TYPE;

typedef enum _FWPS_PACKET_INJECTION_STATE {
	FWPS_PACKET_NOT_INJECTED = 0,
	FWPS_PACKET_INJECTED_BY_SELF = 1,
	FWPS_PACKET_INJECTED_BY_OTHER = 2,
	FWPS_PACKET_PREVIOUSLY_INJECTED_BY_SELF = 3,
} FWPS_PACKET_INJECTION_STATE;

typedef VOID (NTAPI *FWPS_CALLOUT_CLASSIFY_FN0)(
	const FWPS_INCOMING_VALUES0 *inFixedValues,
	const FWPS_INCOMING_METADATA_VALUES0 *inMetaValues,
	VOID *layerData,
	const FWPS_FILTER0 *filter,
	UINT64 flowContext,
	FWPS_CLASSIFY_OUT0 *classifyOut);

typedef NTSTATUS (NTAPI *FWPS_CALLOUT_NOTIFY_FN0)(
	FWPS_CALLOUT_NOTIFY_TYPE notifyType,
	const GUID *filterKey,
	FWPS_FILTER0 *filter);

typedef VOID (NTAPI *FWPS_CALLOUT_FLOW_DELETE_NOTIFY_FN0)(
	UINT16 layerId,
	UINT32 calloutId,
	UINT64 flowContext);

typedef struct _FWPS_CALLOUT0 {
	GUID calloutKey;
	UINT32 flags;
	FWPS_CALLOUT_CLASSIFY_FN0 classifyFn;
	FWPS_CALLOUT_NOTIFY_FN0 notifyFn;
	FWPS_CALLOUT_FLOW_DELETE_NOTIFY_FN0 flowDeleteFn;
} FWPS_CALLOUT0;

typedef VOID (NTAPI *FWPS_INJECT_COMPLETE0)(
	VOID *context,
	NET_BUFFER_LIST *netBufferList,
	BOOLEAN dispatchLevel);

/* Exact x64 WDK ABI static assertions */
_Static_assert(sizeof(FWPS_CALLOUT0) == 48, "FWPS_CALLOUT0 size must be 48");
_Static_assert(__builtin_offsetof(FWPS_CALLOUT0, classifyFn) == 24, "FWPS_CALLOUT0.classifyFn");
_Static_assert(sizeof(FWPS_CLASSIFY_OUT0) == 32, "FWPS_CLASSIFY_OUT0 size must be 32");
_Static_assert(__builtin_offsetof(FWPS_CLASSIFY_OUT0, rights) == 24, "FWPS_CLASSIFY_OUT0.rights");
_Static_assert(__builtin_offsetof(FWPS_CLASSIFY_OUT0, flags) == 28, "FWPS_CLASSIFY_OUT0.flags");
_Static_assert(sizeof(FWPS_INCOMING_VALUE0) == 16, "FWPS_INCOMING_VALUE0 size must be 16");
_Static_assert(sizeof(FWPS_INCOMING_VALUES0) == 16, "FWPS_INCOMING_VALUES0 size must be 16");
_Static_assert(__builtin_offsetof(FWPS_INCOMING_METADATA_VALUES0, currentMetadataValues) == 0, "meta.currentMetadataValues");
_Static_assert(__builtin_offsetof(FWPS_INCOMING_METADATA_VALUES0, flags) == 4, "meta.flags");
_Static_assert(__builtin_offsetof(FWPS_INCOMING_METADATA_VALUES0, reserved) == 8, "meta.reserved");
_Static_assert(__builtin_offsetof(FWPS_INCOMING_METADATA_VALUES0, discardMetadata) == 16, "meta.discardMetadata");
_Static_assert(__builtin_offsetof(FWPS_INCOMING_METADATA_VALUES0, flowHandle) == 32, "meta.flowHandle");
_Static_assert(__builtin_offsetof(FWPS_INCOMING_METADATA_VALUES0, ipHeaderSize) == 40, "meta.ipHeaderSize");
_Static_assert(__builtin_offsetof(FWPS_INCOMING_METADATA_VALUES0, transportHeaderSize) == 44, "meta.transportHeaderSize");
_Static_assert(__builtin_offsetof(FWPS_INCOMING_METADATA_VALUES0, processPath) == 48, "meta.processPath");
_Static_assert(__builtin_offsetof(FWPS_INCOMING_METADATA_VALUES0, token) == 56, "meta.token");
_Static_assert(__builtin_offsetof(FWPS_INCOMING_METADATA_VALUES0, processId) == 64, "meta.processId");
_Static_assert(__builtin_offsetof(FWPS_INCOMING_METADATA_VALUES0, sourceInterfaceIndex) == 72, "meta.sourceInterfaceIndex");
_Static_assert(__builtin_offsetof(FWPS_INCOMING_METADATA_VALUES0, destinationInterfaceIndex) == 76, "meta.destinationInterfaceIndex");
_Static_assert(__builtin_offsetof(FWPS_INCOMING_METADATA_VALUES0, compartmentId) == 80, "meta.compartmentId");

/* ----------------------------------------------------- WFP Layer GUIDs ---- */

static const GUID CBCC_FWPM_LAYER_INBOUND_IPPACKET_V4 = {
	0xc86fd1bf, 0x21cd, 0x497e, { 0xa0, 0xbb, 0x17, 0x42, 0x5c, 0x88, 0x5c, 0x58 }
};
static const GUID CBCC_FWPM_LAYER_INBOUND_IPPACKET_V6 = {
	0xf52032cb, 0x991c, 0x46e7, { 0x97, 0x1d, 0x26, 0x01, 0x45, 0x9a, 0x91, 0xca }
};
static const GUID CBCC_FWPM_LAYER_OUTBOUND_IPPACKET_V4 = {
	0x1e5c9fae, 0x8a84, 0x4135, { 0xa3, 0x31, 0x95, 0x0b, 0x54, 0x22, 0x9e, 0xcd }
};
static const GUID CBCC_FWPM_LAYER_OUTBOUND_IPPACKET_V6 = {
	0xa3b3ab6b, 0x3564, 0x488c, { 0x91, 0x17, 0xf3, 0x4e, 0x82, 0x14, 0x27, 0x63 }
};

/* -------------------------------------------------- fwpkclnt.sys imports ---- */

DECLSPEC_IMPORT NTSTATUS NTAPI FwpsCalloutRegister0(
	PVOID deviceObject,
	const FWPS_CALLOUT0 *callout,
	UINT32 *calloutId);

DECLSPEC_IMPORT NTSTATUS NTAPI FwpsCalloutUnregisterById0(UINT32 calloutId);

DECLSPEC_IMPORT NTSTATUS NTAPI FwpmEngineOpen0(
	const wchar_t *serverName,
	UINT32 authnService,
	PVOID authIdentity,
	const FWPM_SESSION0 *session,
	HANDLE *engineHandle);

DECLSPEC_IMPORT NTSTATUS NTAPI FwpmEngineClose0(HANDLE engineHandle);
DECLSPEC_IMPORT NTSTATUS NTAPI FwpmTransactionBegin0(HANDLE engineHandle, UINT32 flags);
DECLSPEC_IMPORT NTSTATUS NTAPI FwpmTransactionCommit0(HANDLE engineHandle);
DECLSPEC_IMPORT NTSTATUS NTAPI FwpmTransactionAbort0(HANDLE engineHandle);

DECLSPEC_IMPORT NTSTATUS NTAPI FwpmSubLayerAdd0(
	HANDLE engineHandle,
	const FWPM_SUBLAYER0 *subLayer,
	PSECURITY_DESCRIPTOR sd);

DECLSPEC_IMPORT NTSTATUS NTAPI FwpmSubLayerDeleteByKey0(
	HANDLE engineHandle,
	const GUID *key);

DECLSPEC_IMPORT NTSTATUS NTAPI FwpmCalloutAdd0(
	HANDLE engineHandle,
	const FWPM_CALLOUT0 *callout,
	PSECURITY_DESCRIPTOR sd,
	UINT32 *id);

DECLSPEC_IMPORT NTSTATUS NTAPI FwpmCalloutDeleteByKey0(
	HANDLE engineHandle,
	const GUID *key);

DECLSPEC_IMPORT NTSTATUS NTAPI FwpmFilterAdd0(
	HANDLE engineHandle,
	const FWPM_FILTER0 *filter,
	PSECURITY_DESCRIPTOR sd,
	UINT64 *id);

DECLSPEC_IMPORT NTSTATUS NTAPI FwpmFilterDeleteById0(
	HANDLE engineHandle,
	UINT64 id);

DECLSPEC_IMPORT NTSTATUS NTAPI FwpsInjectionHandleCreate0(
	ADDRESS_FAMILY addressFamily,
	UINT32 flags,
	HANDLE *injectionHandle);

DECLSPEC_IMPORT NTSTATUS NTAPI FwpsInjectionHandleDestroy0(HANDLE injectionHandle);

DECLSPEC_IMPORT FWPS_PACKET_INJECTION_STATE NTAPI FwpsQueryPacketInjectionState0(
	HANDLE injectionHandle,
	const NET_BUFFER_LIST *netBufferList,
	HANDLE *injectionContext);

DECLSPEC_IMPORT NTSTATUS NTAPI FwpsAllocateNetBufferAndNetBufferList0(
	NDIS_HANDLE poolHandle,
	SIZE_T contextSize,
	SIZE_T contextBackFill,
	PMDL mdlChain,
	ULONG dataOffset,
	SIZE_T dataLength,
	NET_BUFFER_LIST **netBufferList);

DECLSPEC_IMPORT VOID NTAPI FwpsFreeNetBufferList0(NET_BUFFER_LIST *netBufferList);

DECLSPEC_IMPORT NTSTATUS NTAPI FwpsInjectNetworkSendAsync0(
	HANDLE injectionHandle,
	HANDLE injectionContext,
	UINT32 flags,
	COMPARTMENT_ID compartmentId,
	NET_BUFFER_LIST *netBufferList,
	FWPS_INJECT_COMPLETE0 completionFn,
	HANDLE completionContext);

DECLSPEC_IMPORT NTSTATUS NTAPI FwpsInjectNetworkReceiveAsync0(
	HANDLE injectionHandle,
	HANDLE injectionContext,
	UINT32 flags,
	COMPARTMENT_ID compartmentId,
	IF_INDEX interfaceIndex,
	IF_INDEX subInterfaceIndex,
	NET_BUFFER_LIST *netBufferList,
	FWPS_INJECT_COMPLETE0 completionFn,
	HANDLE completionContext);

#endif /* CBCC_WIN_WFP_SHIM_H */
