/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Minimal x86_64 kernel-mode NDIS 6 + WFP (fwpstypes/fwpsk/fwpmk) ABI shim
 * for cross-compiling Windows WFP callout drivers with MinGW-w64 GCC.
 *
 * Every structure layout is locked down with C11 _Static_assert checks against
 * the verified x64 Windows WDK ABI and MinGW-w64 fwptypes.h / fwpmtypes.h.
 */

#ifndef CBFTCP_WFP_SHIM_H
#define CBFTCP_WFP_SHIM_H

#include <ntddk.h>
#include <stddef.h>

#if !defined(_M_AMD64) && !defined(__x86_64__)
#error "wfp_shim.h ABI assertions are verified for x86_64 Windows only"
#endif

/* =========================================================================
 * Address families & network constants
 * ========================================================================= */

#ifndef AF_UNSPEC
#define AF_UNSPEC 0
#endif
#ifndef AF_INET
#define AF_INET   2
#endif
#ifndef AF_INET6
#define AF_INET6  23
#endif

#ifndef IPPROTO_TCP
#define IPPROTO_TCP 6
#endif
#ifndef IPPROTO_UDP
#define IPPROTO_UDP 17
#endif

#define RPC_C_AUTHN_WINNT 10u

typedef ULONG COMPARTMENT_ID;
typedef ULONG IF_INDEX;

#ifndef UNSPECIFIED_COMPARTMENT_ID
#define UNSPECIFIED_COMPARTMENT_ID 0u
#endif

/* =========================================================================
 * NDIS 6 minimal definitions (MinGW ddk/ndis.h is NDIS 5.x only)
 * ========================================================================= */

typedef PVOID NDIS_HANDLE;
typedef int   NDIS_STATUS;

#define NDIS_STATUS_SUCCESS ((NDIS_STATUS)0x00000000L)

#define NDIS_OBJECT_TYPE_DEFAULT                       0x80u
#define NDIS_PROTOCOL_ID_DEFAULT                       0x00u
#define NET_BUFFER_LIST_POOL_PARAMETERS_REVISION_1     1u

typedef struct _NDIS_OBJECT_HEADER {
    UCHAR  Type;
    UCHAR  Revision;
    USHORT Size;
} NDIS_OBJECT_HEADER;

typedef struct _NET_BUFFER_LIST_POOL_PARAMETERS {
    NDIS_OBJECT_HEADER Header;
    UCHAR              ProtocolId;
    BOOLEAN            fAllocateNetBuffer;
    USHORT             ContextSize;
    ULONG              PoolTag;
    ULONG              DataSize;
} NET_BUFFER_LIST_POOL_PARAMETERS;

#define NDIS_SIZEOF_NET_BUFFER_LIST_POOL_PARAMETERS_REVISION_1 \
    ((USHORT)sizeof(NET_BUFFER_LIST_POOL_PARAMETERS))

_Static_assert(sizeof(NDIS_OBJECT_HEADER) == 4, "NDIS_OBJECT_HEADER size");
_Static_assert(sizeof(NET_BUFFER_LIST_POOL_PARAMETERS) == 16,
               "NET_BUFFER_LIST_POOL_PARAMETERS rev1 size");

typedef struct _NET_BUFFER {
    union {
        struct {
            struct _NET_BUFFER *Next;
            PMDL                CurrentMdl;
            ULONG               CurrentMdlOffset;
            union {
                ULONG  DataLength;
                SIZE_T stDataLength;
            };
            PMDL  MdlChain;
            ULONG DataOffset;
        };
        SLIST_HEADER Link;
    };
} NET_BUFFER, *PNET_BUFFER;

_Static_assert(offsetof(NET_BUFFER, Next) == 0, "NET_BUFFER.Next");
_Static_assert(offsetof(NET_BUFFER, CurrentMdl) == 8, "NET_BUFFER.CurrentMdl");
_Static_assert(offsetof(NET_BUFFER, CurrentMdlOffset) == 16, "NET_BUFFER.CurrentMdlOffset");
_Static_assert(offsetof(NET_BUFFER, DataLength) == 24, "NET_BUFFER.DataLength");
_Static_assert(offsetof(NET_BUFFER, MdlChain) == 32, "NET_BUFFER.MdlChain");
_Static_assert(offsetof(NET_BUFFER, DataOffset) == 40, "NET_BUFFER.DataOffset");

typedef struct _NET_BUFFER_LIST {
    union {
        struct {
            struct _NET_BUFFER_LIST *Next;
            PNET_BUFFER              FirstNetBuffer;
        };
        SLIST_HEADER Link;
    };
    PVOID                    Context;
    struct _NET_BUFFER_LIST *ParentNetBufferList;
    NDIS_HANDLE              NdisPoolHandle;
    PVOID                    NdisReserved[2];
    PVOID                    ProtocolReserved[4];
    PVOID                    MiniportReserved[2];
    PVOID                    Scratch;
    NDIS_HANDLE              SourceHandle;
    ULONG                    NblFlags;
    LONG                     ChildRefCount;
    ULONG                    Flags;
    NTSTATUS                 Status;
} NET_BUFFER_LIST, *PNET_BUFFER_LIST;

_Static_assert(offsetof(NET_BUFFER_LIST, Next) == 0, "NBL.Next");
_Static_assert(offsetof(NET_BUFFER_LIST, FirstNetBuffer) == 8, "NBL.FirstNetBuffer");
_Static_assert(offsetof(NET_BUFFER_LIST, Status) == 132, "NBL.Status");

#define NET_BUFFER_LIST_NEXT_NBL(_NBL) ((_NBL)->Next)
#define NET_BUFFER_LIST_FIRST_NB(_NBL) ((_NBL)->FirstNetBuffer)
#define NET_BUFFER_NEXT_NB(_NB)        ((_NB)->Next)
#define NET_BUFFER_DATA_LENGTH(_NB)    ((_NB)->DataLength)

typedef PMDL (NTAPI *NET_BUFFER_ALLOCATE_MDL_HANDLER)(ULONG DataSize);
typedef VOID (NTAPI *NET_BUFFER_FREE_MDL_HANDLER)(PMDL Mdl);

NTKERNELAPI BOOLEAN NTAPI SeTokenIsAdmin(PACCESS_TOKEN Token);

DECLSPEC_IMPORT NDIS_HANDLE NTAPI NdisAllocateNetBufferListPool(
    NDIS_HANDLE                      NdisHandle,
    NET_BUFFER_LIST_POOL_PARAMETERS *Parameters
);

DECLSPEC_IMPORT VOID NTAPI NdisFreeNetBufferListPool(
    NDIS_HANDLE PoolHandle
);

DECLSPEC_IMPORT PVOID NTAPI NdisGetDataBuffer(
    PNET_BUFFER NetBuffer,
    ULONG       BytesNeeded,
    PVOID       Storage,
    UINT32      AlignMultiple,
    UINT32      AlignOffset
);

DECLSPEC_IMPORT NDIS_STATUS NTAPI NdisRetreatNetBufferDataStart(
    PNET_BUFFER                     NetBuffer,
    ULONG                           DataOffsetDelta,
    ULONG                           DataBackFill,
    NET_BUFFER_ALLOCATE_MDL_HANDLER AllocateMdlHandler
);

DECLSPEC_IMPORT VOID NTAPI NdisAdvanceNetBufferDataStart(
    PNET_BUFFER                 NetBuffer,
    ULONG                       DataOffsetDelta,
    BOOLEAN                     FreeMdl,
    NET_BUFFER_FREE_MDL_HANDLER FreeMdlHandler
);

/* =========================================================================
 * WFP base types (exact match with fwptypes.h & fwpmtypes.h on x64)
 * ========================================================================= */

typedef UINT32 FWP_ACTION_TYPE;

#define FWP_ACTION_FLAG_TERMINATING     0x00001000u
#define FWP_ACTION_FLAG_NON_TERMINATING 0x00002000u
#define FWP_ACTION_FLAG_CALLOUT         0x00004000u

#define FWP_ACTION_BLOCK                (0x1u | FWP_ACTION_FLAG_TERMINATING)
#define FWP_ACTION_PERMIT               (0x2u | FWP_ACTION_FLAG_TERMINATING)
#define FWP_ACTION_CALLOUT_TERMINATING  (0x3u | FWP_ACTION_FLAG_CALLOUT | FWP_ACTION_FLAG_TERMINATING)
#define FWP_ACTION_CALLOUT_INSPECTION   (0x4u | FWP_ACTION_FLAG_CALLOUT | FWP_ACTION_FLAG_NON_TERMINATING)
#define FWP_ACTION_CALLOUT_UNKNOWN      (0x5u | FWP_ACTION_FLAG_CALLOUT)
#define FWP_ACTION_CONTINUE             (0x6u | FWP_ACTION_FLAG_NON_TERMINATING)

#define FWP_CONDITION_FLAG_IS_LOOPBACK        0x00000001u
#define FWP_CONDITION_FLAG_IS_FRAGMENT        0x00000020u
#define FWP_CONDITION_FLAG_IS_FRAGMENT_GROUP  0x00000040u

#define FWPM_SESSION_FLAG_DYNAMIC             0x00000001u

typedef enum FWP_DATA_TYPE_ {
    FWP_EMPTY = 0,
    FWP_UINT8 = 1,
    FWP_UINT16 = 2,
    FWP_UINT32 = 3,
    FWP_UINT64 = 4,
    FWP_INT8 = 5,
    FWP_INT16 = 6,
    FWP_INT32 = 7,
    FWP_INT64 = 8,
    FWP_FLOAT = 9,
    FWP_DOUBLE = 10,
    FWP_BYTE_ARRAY16_TYPE = 11,
    FWP_BYTE_BLOB_TYPE = 12,
    FWP_SID = 13,
    FWP_SECURITY_DESCRIPTOR_TYPE = 14,
    FWP_TOKEN_INFORMATION_TYPE = 15,
    FWP_TOKEN_ACCESS_INFORMATION_TYPE = 16,
    FWP_UNICODE_STRING_TYPE = 17,
    FWP_BYTE_ARRAY6_TYPE = 18
} FWP_DATA_TYPE;

typedef struct FWP_BYTE_BLOB_ {
    UINT32 size;
    UINT8 *data;
} FWP_BYTE_BLOB;

typedef struct FWP_VALUE0_ {
    FWP_DATA_TYPE type;
    union {
        UINT8   uint8;
        UINT16  uint16;
        UINT32  uint32;
        UINT64 *uint64;
        INT8    int8;
        INT16   int16;
        INT32   int32;
        INT64  *int64;
        PVOID   ptr;
    };
} FWP_VALUE0;

typedef struct FWPM_DISPLAY_DATA0_ {
    wchar_t *name;
    wchar_t *description;
} FWPM_DISPLAY_DATA0;

typedef struct FWPM_SESSION0_ {
    GUID               sessionKey;
    FWPM_DISPLAY_DATA0 displayData;
    UINT32             flags;
    UINT32             txnWaitTimeoutInMSec;
    ULONG              processId;
    PVOID              sid;
    wchar_t           *username;
    int                kernelMode;
} FWPM_SESSION0;

typedef struct FWPM_PROVIDER0_ {
    GUID               providerKey;
    FWPM_DISPLAY_DATA0 displayData;
    UINT32             flags;
    FWP_BYTE_BLOB      providerData;
    wchar_t           *serviceName;
} FWPM_PROVIDER0;

typedef struct FWPM_SUBLAYER0_ {
    GUID               subLayerKey;
    FWPM_DISPLAY_DATA0 displayData;
    UINT16             flags;
    GUID              *providerKey;
    FWP_BYTE_BLOB      providerData;
    UINT16             weight;
} FWPM_SUBLAYER0;

typedef struct FWPM_CALLOUT0_ {
    GUID               calloutKey;
    FWPM_DISPLAY_DATA0 displayData;
    UINT32             flags;
    GUID              *providerKey;
    FWP_BYTE_BLOB      providerData;
    GUID               applicableLayer;
    UINT32             calloutId;
} FWPM_CALLOUT0;

typedef struct FWPM_ACTION0_ {
    FWP_ACTION_TYPE type;
    union {
        GUID filterType;
        GUID calloutKey;
    };
} FWPM_ACTION0;

typedef struct FWPM_FILTER_CONDITION0_ FWPM_FILTER_CONDITION0;

typedef struct FWPM_FILTER0_ {
    GUID                    filterKey;
    FWPM_DISPLAY_DATA0      displayData;
    UINT32                  flags;
    GUID                   *providerKey;
    FWP_BYTE_BLOB           providerData;
    GUID                    layerKey;
    GUID                    subLayerKey;
    FWP_VALUE0              weight;
    UINT32                  numFilterConditions;
    FWPM_FILTER_CONDITION0 *filterCondition;
    FWPM_ACTION0            action;
    union {
        UINT64 rawContext;
        GUID   providerContextKey;
    };
    GUID                   *reserved;
    UINT64                  filterId;
    FWP_VALUE0              effectiveWeight;
} FWPM_FILTER0;

_Static_assert(sizeof(FWP_BYTE_BLOB) == 16, "FWP_BYTE_BLOB size");
_Static_assert(sizeof(FWP_VALUE0) == 16, "FWP_VALUE0 size");
_Static_assert(sizeof(FWPM_DISPLAY_DATA0) == 16, "FWPM_DISPLAY_DATA0 size");
_Static_assert(sizeof(FWPM_SESSION0) == 72, "FWPM_SESSION0 size");
_Static_assert(offsetof(FWPM_SESSION0, flags) == 32, "FWPM_SESSION0.flags");
_Static_assert(offsetof(FWPM_SESSION0, kernelMode) == 64, "FWPM_SESSION0.kernelMode");
_Static_assert(sizeof(FWPM_PROVIDER0) == 64, "FWPM_PROVIDER0 size");
_Static_assert(offsetof(FWPM_PROVIDER0, serviceName) == 56, "FWPM_PROVIDER0.serviceName");
_Static_assert(sizeof(FWPM_SUBLAYER0) == 72, "FWPM_SUBLAYER0 size");
_Static_assert(offsetof(FWPM_SUBLAYER0, weight) == 64, "FWPM_SUBLAYER0.weight");
_Static_assert(sizeof(FWPM_CALLOUT0) == 88, "FWPM_CALLOUT0 size");
_Static_assert(offsetof(FWPM_CALLOUT0, applicableLayer) == 64, "FWPM_CALLOUT0.applicableLayer");
_Static_assert(offsetof(FWPM_CALLOUT0, calloutId) == 80, "FWPM_CALLOUT0.calloutId");
_Static_assert(sizeof(FWPM_ACTION0) == 20, "FWPM_ACTION0 size");
_Static_assert(offsetof(FWPM_ACTION0, calloutKey) == 4, "FWPM_ACTION0.calloutKey");
_Static_assert(sizeof(FWPM_FILTER0) == 200, "FWPM_FILTER0 size");
_Static_assert(offsetof(FWPM_FILTER0, layerKey) == 64, "FWPM_FILTER0.layerKey");
_Static_assert(offsetof(FWPM_FILTER0, subLayerKey) == 80, "FWPM_FILTER0.subLayerKey");
_Static_assert(offsetof(FWPM_FILTER0, weight) == 96, "FWPM_FILTER0.weight");
_Static_assert(offsetof(FWPM_FILTER0, numFilterConditions) == 112, "FWPM_FILTER0.numFilterConditions");
_Static_assert(offsetof(FWPM_FILTER0, action) == 128, "FWPM_FILTER0.action");
_Static_assert(offsetof(FWPM_FILTER0, filterId) == 176, "FWPM_FILTER0.filterId");

/* =========================================================================
 * WFP callout runtime types (fwpstypes.h / fwpsk.h)
 * ========================================================================= */

#define FWPS_RIGHT_ACTION_WRITE         0x00000001u
#define FWPS_CLASSIFY_OUT_FLAG_ABSORB   0x00000001u

#define FWPS_INJECTION_TYPE_STREAM      0x00000001u
#define FWPS_INJECTION_TYPE_TRANSPORT   0x00000002u
#define FWPS_INJECTION_TYPE_NETWORK     0x00000004u
#define FWPS_INJECTION_TYPE_FORWARD     0x00000008u

#define FWPS_METADATA_FIELD_DISCARD_REASON              0x00000001u
#define FWPS_METADATA_FIELD_FLOW_HANDLE                 0x00000002u
#define FWPS_METADATA_FIELD_IP_HEADER_SIZE              0x00000004u
#define FWPS_METADATA_FIELD_PROCESS_PATH                0x00000008u
#define FWPS_METADATA_FIELD_TOKEN                       0x00000010u
#define FWPS_METADATA_FIELD_PROCESS_ID                  0x00000020u
#define FWPS_METADATA_FIELD_SYSTEM_FLAGS                0x00000040u
#define FWPS_METADATA_FIELD_RESERVED                    0x00000080u
#define FWPS_METADATA_FIELD_SOURCE_INTERFACE_INDEX      0x00000100u
#define FWPS_METADATA_FIELD_DESTINATION_INTERFACE_INDEX 0x00000200u
#define FWPS_METADATA_FIELD_TRANSPORT_HEADER_SIZE       0x00000400u
#define FWPS_METADATA_FIELD_COMPARTMENT_ID              0x00000800u

typedef enum FWPS_CALLOUT_NOTIFY_TYPE_ {
    FWPS_CALLOUT_NOTIFY_ADD_FILTER = 0,
    FWPS_CALLOUT_NOTIFY_DELETE_FILTER = 1,
    FWPS_CALLOUT_NOTIFY_ADD_FILTER_POST_COMMIT = 2,
    FWPS_CALLOUT_NOTIFY_TYPE_MAX = 3
} FWPS_CALLOUT_NOTIFY_TYPE;

typedef enum FWPS_PACKET_INJECTION_STATE_ {
    FWPS_PACKET_NOT_INJECTED = 0,
    FWPS_PACKET_INJECTED_BY_SELF = 1,
    FWPS_PACKET_INJECTED_BY_OTHER = 2,
    FWPS_PACKET_PREVIOUSLY_INJECTED_BY_SELF = 3,
    FWPS_PACKET_INJECTION_STATE_MAX = 4
} FWPS_PACKET_INJECTION_STATE;

/* Verified FWPS_FIELDS indices for INBOUND/OUTBOUND IPPACKET V4/V6 */
enum {
    FWPS_FIELDS_INBOUND_IPPACKET_V4_IP_LOCAL_ADDRESS      = 0,
    FWPS_FIELDS_INBOUND_IPPACKET_V4_IP_REMOTE_ADDRESS     = 1,
    FWPS_FIELDS_INBOUND_IPPACKET_V4_IP_LOCAL_ADDRESS_TYPE = 2,
    FWPS_FIELDS_INBOUND_IPPACKET_V4_IP_LOCAL_INTERFACE    = 3,
    FWPS_FIELDS_INBOUND_IPPACKET_V4_INTERFACE_INDEX       = 4,
    FWPS_FIELDS_INBOUND_IPPACKET_V4_SUB_INTERFACE_INDEX   = 5,
    FWPS_FIELDS_INBOUND_IPPACKET_V4_FLAGS                 = 6,
    FWPS_FIELDS_INBOUND_IPPACKET_V4_INTERFACE_TYPE        = 7,
    FWPS_FIELDS_INBOUND_IPPACKET_V4_TUNNEL_TYPE           = 8,
    FWPS_FIELDS_INBOUND_IPPACKET_V4_COMPARTMENT_ID        = 9
};

enum {
    FWPS_FIELDS_OUTBOUND_IPPACKET_V4_IP_LOCAL_ADDRESS      = 0,
    FWPS_FIELDS_OUTBOUND_IPPACKET_V4_IP_LOCAL_ADDRESS_TYPE = 1,
    FWPS_FIELDS_OUTBOUND_IPPACKET_V4_IP_REMOTE_ADDRESS     = 2,
    FWPS_FIELDS_OUTBOUND_IPPACKET_V4_IP_LOCAL_INTERFACE    = 3,
    FWPS_FIELDS_OUTBOUND_IPPACKET_V4_INTERFACE_INDEX       = 4,
    FWPS_FIELDS_OUTBOUND_IPPACKET_V4_SUB_INTERFACE_INDEX   = 5,
    FWPS_FIELDS_OUTBOUND_IPPACKET_V4_FLAGS                 = 6,
    FWPS_FIELDS_OUTBOUND_IPPACKET_V4_INTERFACE_TYPE        = 7,
    FWPS_FIELDS_OUTBOUND_IPPACKET_V4_TUNNEL_TYPE           = 8,
    FWPS_FIELDS_OUTBOUND_IPPACKET_V4_COMPARTMENT_ID        = 9
};

typedef struct FWPS_INCOMING_VALUE0_ {
    FWP_VALUE0 value;
} FWPS_INCOMING_VALUE0;

typedef struct FWPS_INCOMING_VALUES0_ {
    UINT16                layerId;
    UINT32                valueCount;
    FWPS_INCOMING_VALUE0 *incomingValue;
} FWPS_INCOMING_VALUES0;

typedef struct FWPS_DISCARD_METADATA0_ {
    UINT32 discardModule;
    UINT32 discardReason;
    UINT64 filterId;
} FWPS_DISCARD_METADATA0;

typedef struct FWPS_INCOMING_METADATA_VALUES0_ {
    UINT32                 currentMetadataValues;
    UINT32                 flags;
    UINT64                 reserved;
    FWPS_DISCARD_METADATA0 discardMetadata;
    UINT64                 flowHandle;
    UINT32                 ipHeaderSize;
    UINT32                 transportHeaderSize;
    FWP_BYTE_BLOB         *processPath;
    UINT64                 token;
    UINT64                 processId;
    UINT32                 sourceInterfaceIndex;
    UINT32                 destinationInterfaceIndex;
    ULONG                  compartmentId;
} FWPS_INCOMING_METADATA_VALUES0;

typedef struct FWPS_CLASSIFY_OUT0_ {
    FWP_ACTION_TYPE actionType;
    UINT64          outContext;
    UINT64          filterId;
    UINT32          rights;
    UINT32          flags;
    UINT32          reserved;
} FWPS_CLASSIFY_OUT0;

typedef struct FWPS_FILTER0_ FWPS_FILTER0;

typedef VOID (NTAPI *FWPS_CALLOUT_CLASSIFY_FN0)(
    const FWPS_INCOMING_VALUES0          *inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0 *inMetaValues,
    VOID                                 *layerData,
    const FWPS_FILTER0                   *filter,
    UINT64                                flowContext,
    FWPS_CLASSIFY_OUT0                   *classifyOut
);

typedef NTSTATUS (NTAPI *FWPS_CALLOUT_NOTIFY_FN0)(
    FWPS_CALLOUT_NOTIFY_TYPE notifyType,
    const GUID              *filterKey,
    FWPS_FILTER0            *filter
);

typedef VOID (NTAPI *FWPS_CALLOUT_FLOW_DELETE_NOTIFY_FN0)(
    UINT16 layerId,
    UINT32 calloutId,
    UINT64 flowContext
);

typedef struct FWPS_CALLOUT0_ {
    GUID                                calloutKey;
    UINT32                              flags;
    FWPS_CALLOUT_CLASSIFY_FN0           classifyFn;
    FWPS_CALLOUT_NOTIFY_FN0             notifyFn;
    FWPS_CALLOUT_FLOW_DELETE_NOTIFY_FN0 flowDeleteFn;
} FWPS_CALLOUT0;

typedef VOID (NTAPI *FWPS_INJECT_COMPLETE0)(
    VOID            *context,
    NET_BUFFER_LIST *netBufferList,
    BOOLEAN          dispatchLevel
);

_Static_assert(sizeof(FWPS_INCOMING_VALUE0) == 16, "FWPS_INCOMING_VALUE0 size");
_Static_assert(sizeof(FWPS_INCOMING_VALUES0) == 16, "FWPS_INCOMING_VALUES0 size");
_Static_assert(sizeof(FWPS_DISCARD_METADATA0) == 16, "FWPS_DISCARD_METADATA0 size");
_Static_assert(offsetof(FWPS_INCOMING_METADATA_VALUES0, currentMetadataValues) == 0, "meta.currentMetadataValues");
_Static_assert(offsetof(FWPS_INCOMING_METADATA_VALUES0, flags) == 4, "meta.flags");
_Static_assert(offsetof(FWPS_INCOMING_METADATA_VALUES0, reserved) == 8, "meta.reserved");
_Static_assert(offsetof(FWPS_INCOMING_METADATA_VALUES0, discardMetadata) == 16, "meta.discardMetadata");
_Static_assert(offsetof(FWPS_INCOMING_METADATA_VALUES0, flowHandle) == 32, "meta.flowHandle");
_Static_assert(offsetof(FWPS_INCOMING_METADATA_VALUES0, ipHeaderSize) == 40, "meta.ipHeaderSize");
_Static_assert(offsetof(FWPS_INCOMING_METADATA_VALUES0, transportHeaderSize) == 44, "meta.transportHeaderSize");
_Static_assert(offsetof(FWPS_INCOMING_METADATA_VALUES0, processPath) == 48, "meta.processPath");
_Static_assert(offsetof(FWPS_INCOMING_METADATA_VALUES0, token) == 56, "meta.token");
_Static_assert(offsetof(FWPS_INCOMING_METADATA_VALUES0, processId) == 64, "meta.processId");
_Static_assert(offsetof(FWPS_INCOMING_METADATA_VALUES0, sourceInterfaceIndex) == 72, "meta.sourceInterfaceIndex");
_Static_assert(offsetof(FWPS_INCOMING_METADATA_VALUES0, destinationInterfaceIndex) == 76, "meta.destinationInterfaceIndex");
_Static_assert(offsetof(FWPS_INCOMING_METADATA_VALUES0, compartmentId) == 80, "meta.compartmentId");
_Static_assert(sizeof(FWPS_CLASSIFY_OUT0) == 40, "FWPS_CLASSIFY_OUT0 size");
_Static_assert(offsetof(FWPS_CLASSIFY_OUT0, actionType) == 0, "classifyOut.actionType");
_Static_assert(offsetof(FWPS_CLASSIFY_OUT0, outContext) == 8, "classifyOut.outContext");
_Static_assert(offsetof(FWPS_CLASSIFY_OUT0, filterId) == 16, "classifyOut.filterId");
_Static_assert(offsetof(FWPS_CLASSIFY_OUT0, rights) == 24, "classifyOut.rights");
_Static_assert(offsetof(FWPS_CLASSIFY_OUT0, flags) == 28, "classifyOut.flags");
_Static_assert(offsetof(FWPS_CLASSIFY_OUT0, reserved) == 32, "classifyOut.reserved");
_Static_assert(sizeof(FWPS_CALLOUT0) == 48, "FWPS_CALLOUT0 size");
_Static_assert(offsetof(FWPS_CALLOUT0, calloutKey) == 0, "callout.calloutKey");
_Static_assert(offsetof(FWPS_CALLOUT0, flags) == 16, "callout.flags");
_Static_assert(offsetof(FWPS_CALLOUT0, classifyFn) == 24, "callout.classifyFn");
_Static_assert(offsetof(FWPS_CALLOUT0, notifyFn) == 32, "callout.notifyFn");
_Static_assert(offsetof(FWPS_CALLOUT0, flowDeleteFn) == 40, "callout.flowDeleteFn");

/* =========================================================================
 * Built-in WFP Layer GUIDs (verified against WDK fwpmk.h)
 * ========================================================================= */

/* {c86fd1bf-21cd-497e-a0bb-17425c885c58} */
static const GUID CBFTCP_FWPM_LAYER_INBOUND_IPPACKET_V4 = {
    0xc86fd1bf, 0x21cd, 0x497e, {0xa0, 0xbb, 0x17, 0x42, 0x5c, 0x88, 0x5c, 0x58}
};

/* {f52032cb-991c-46e7-971d-2601459a91ca} */
static const GUID CBFTCP_FWPM_LAYER_INBOUND_IPPACKET_V6 = {
    0xf52032cb, 0x991c, 0x46e7, {0x97, 0x1d, 0x26, 0x01, 0x45, 0x9a, 0x91, 0xca}
};

/* {1e5c9fae-8a84-4135-a331-950b54229ecd} */
static const GUID CBFTCP_FWPM_LAYER_OUTBOUND_IPPACKET_V4 = {
    0x1e5c9fae, 0x8a84, 0x4135, {0xa3, 0x31, 0x95, 0x0b, 0x54, 0x22, 0x9e, 0xcd}
};

/* {a3b3ab6b-3564-488c-9117-f34e82142763} */
static const GUID CBFTCP_FWPM_LAYER_OUTBOUND_IPPACKET_V6 = {
    0xa3b3ab6b, 0x3564, 0x488c, {0x91, 0x17, 0xf3, 0x4e, 0x82, 0x14, 0x27, 0x63}
};

/* =========================================================================
 * fwpkclnt.sys kernel imports
 * ========================================================================= */

DECLSPEC_IMPORT NTSTATUS NTAPI FwpmEngineOpen0(
    const wchar_t       *serverName,
    UINT32               authnService,
    PVOID                authIdentity,
    const FWPM_SESSION0 *session,
    HANDLE              *engineHandle
);

DECLSPEC_IMPORT NTSTATUS NTAPI FwpmEngineClose0(
    HANDLE engineHandle
);

DECLSPEC_IMPORT NTSTATUS NTAPI FwpmTransactionBegin0(
    HANDLE engineHandle,
    UINT32 flags
);

DECLSPEC_IMPORT NTSTATUS NTAPI FwpmTransactionCommit0(
    HANDLE engineHandle
);

DECLSPEC_IMPORT NTSTATUS NTAPI FwpmTransactionAbort0(
    HANDLE engineHandle
);

DECLSPEC_IMPORT NTSTATUS NTAPI FwpmProviderAdd0(
    HANDLE                engineHandle,
    const FWPM_PROVIDER0 *provider,
    PSECURITY_DESCRIPTOR  sd
);

DECLSPEC_IMPORT NTSTATUS NTAPI FwpmSubLayerAdd0(
    HANDLE                engineHandle,
    const FWPM_SUBLAYER0 *subLayer,
    PSECURITY_DESCRIPTOR  sd
);

DECLSPEC_IMPORT NTSTATUS NTAPI FwpmCalloutAdd0(
    HANDLE               engineHandle,
    const FWPM_CALLOUT0 *callout,
    PSECURITY_DESCRIPTOR sd,
    UINT32              *id
);

DECLSPEC_IMPORT NTSTATUS NTAPI FwpmFilterAdd0(
    HANDLE               engineHandle,
    const FWPM_FILTER0  *filter,
    PSECURITY_DESCRIPTOR sd,
    UINT64              *id
);

DECLSPEC_IMPORT NTSTATUS NTAPI FwpsCalloutRegister0(
    VOID                *deviceObject,
    const FWPS_CALLOUT0 *callout,
    UINT32              *calloutId
);

DECLSPEC_IMPORT NTSTATUS NTAPI FwpsCalloutUnregisterById0(
    const UINT32 calloutId
);

DECLSPEC_IMPORT NTSTATUS NTAPI FwpsInjectionHandleCreate0(
    UINT16  addressFamily,
    UINT32  flags,
    HANDLE *injectionHandle
);

DECLSPEC_IMPORT NTSTATUS NTAPI FwpsInjectionHandleDestroy0(
    HANDLE injectionHandle
);

DECLSPEC_IMPORT FWPS_PACKET_INJECTION_STATE NTAPI FwpsQueryPacketInjectionState0(
    HANDLE                 injectionHandle,
    const NET_BUFFER_LIST *netBufferList,
    HANDLE                *injectionContext
);

DECLSPEC_IMPORT NTSTATUS NTAPI FwpsAllocateNetBufferAndNetBufferList0(
    NDIS_HANDLE      poolHandle,
    USHORT           contextSize,
    USHORT           contextBackFill,
    PMDL             mdlChain,
    ULONG            dataOffset,
    SIZE_T           dataLength,
    NET_BUFFER_LIST **netBufferList
);

DECLSPEC_IMPORT VOID NTAPI FwpsFreeNetBufferList0(
    NET_BUFFER_LIST *netBufferList
);

DECLSPEC_IMPORT NTSTATUS NTAPI FwpsInjectNetworkSendAsync0(
    HANDLE                injectionHandle,
    HANDLE                injectionContext,
    UINT32                flags,
    COMPARTMENT_ID        compartmentId,
    NET_BUFFER_LIST      *netBufferList,
    FWPS_INJECT_COMPLETE0 completionFn,
    HANDLE                completionContext
);

DECLSPEC_IMPORT NTSTATUS NTAPI FwpsInjectNetworkReceiveAsync0(
    HANDLE                injectionHandle,
    HANDLE                injectionContext,
    UINT32                flags,
    COMPARTMENT_ID        compartmentId,
    IF_INDEX              interfaceIndex,
    IF_INDEX              subInterfaceIndex,
    NET_BUFFER_LIST      *netBufferList,
    FWPS_INJECT_COMPLETE0 completionFn,
    HANDLE                completionContext
);

#endif /* CBFTCP_WFP_SHIM_H */
