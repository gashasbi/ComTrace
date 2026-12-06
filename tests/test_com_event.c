#include <stdio.h>
#include <wchar.h>
#include "com_event.h"

typedef struct {
    USHORT event_id;
    UCHAR version;
    UCHAR opcode;
    const wchar_t *operation;
    const wchar_t *phase;
} TestCase;

static const GUID com_perf_provider = {
    0xB8D6861BUL,
    0xD20FU,
    0x4EECU,
    {0xBB, 0xAE, 0x87, 0xE0, 0xDD, 0x80, 0x60, 0x2B}
};

static const GUID other_provider = {
    0xD4263C98UL,
    0x310CU,
    0x4D97U,
    {0xBA, 0x39, 0xB5, 0x53, 0x54, 0xF0, 0x85, 0x84}
};

static const GUID com_runtime_provider = {
    0xBF406804UL,
    0x6AFAU,
    0x46E7U,
    {0x8A, 0x48, 0x6C, 0x35, 0x7E, 0x1D, 0x6D, 0x61}
};

static const GUID rpc_provider = {
    0x6AD52B32UL,
    0xD609U,
    0x4BE9U,
    {0xAE, 0x07, 0xCE, 0x8D, 0xAE, 0x93, 0x7E, 0x39}
};

static const GUID rpcss_provider = {
    0xD8975F88UL,
    0x7DDBU,
    0x4ED0U,
    {0x91, 0xBF, 0x3A, 0xDF, 0x48, 0xC4, 0x8E, 0x0C}
};

static int run_mapping_case(const TestCase *test_case)
{
    const wchar_t *operation = NULL;
    const wchar_t *phase = NULL;

    if (!comtrace_classify_com_event(
            &com_perf_provider,
            test_case->event_id,
            test_case->version,
            test_case->opcode,
            &operation,
            &phase)) {
        fwprintf(stderr, L"Expected classification for event %u\n",
            (unsigned int)test_case->event_id);
        return 0;
    }

    if (operation == NULL || phase == NULL ||
        wcscmp(operation, test_case->operation) != 0 ||
        wcscmp(phase, test_case->phase) != 0) {
        fwprintf(stderr, L"Unexpected classification for event %u\n",
            (unsigned int)test_case->event_id);
        return 0;
    }

    return 1;
}

static int run_rejection_case(
    const GUID *provider_id,
    USHORT event_id,
    UCHAR version,
    UCHAR opcode
)
{
    const wchar_t *operation = L"unchanged_operation";
    const wchar_t *phase = L"unchanged_phase";

    if (comtrace_classify_com_event(
            provider_id,
            event_id,
            version,
            opcode,
            &operation,
            &phase)) {
        fwprintf(stderr, L"Unexpected classification for event %u\n",
            (unsigned int)event_id);
        return 0;
    }

    if (operation != NULL || phase != NULL) {
        fputs("Rejected COM classification did not clear output values\n", stderr);
        return 0;
    }

    return 1;
}

static int run_null_argument_cases(void)
{
    const wchar_t *operation;
    const wchar_t *phase;

    operation = L"unchanged_operation";
    phase = L"unchanged_phase";
    if (comtrace_classify_com_event(
            NULL, 5U, 0U, 1U, &operation, &phase) ||
        operation != NULL ||
        phase != NULL) {
        fputs("Null provider handling failed\n", stderr);
        return 0;
    }

    operation = L"unchanged_operation";
    phase = L"unchanged_phase";
    if (comtrace_classify_com_event(
            &com_perf_provider, 5U, 0U, 1U, NULL, &phase) ||
        phase != NULL) {
        fputs("Null operation output handling failed\n", stderr);
        return 0;
    }

    operation = L"unchanged_operation";
    phase = L"unchanged_phase";
    if (comtrace_classify_com_event(
            &com_perf_provider, 5U, 0U, 1U, &operation, NULL) ||
        operation != NULL) {
        fputs("Null phase output handling failed\n", stderr);
        return 0;
    }

    if (comtrace_classify_com_event(
            NULL, 5U, 0U, 1U, NULL, NULL)) {
        fputs("Multiple null arguments were unexpectedly accepted\n", stderr);
        return 0;
    }

    return 1;
}


static const GUID com_rundown_provider = {
    0x2957313DUL,
    0xFCAAU,
    0x5D4AU,
    {0x2F, 0x69, 0x32, 0xCE, 0x5F, 0x0A, 0xC4, 0x4E}
};

static int test_com_rundown_classification(void)
{
    static const wchar_t *const expected_names[] = {
        L"RundownInstrumentation",
        L"RundownInstrumentation2",
        L"RundownInstrumentation3",
        L"RundownInstrumentation4",
        L"RundownInstrumentation5",
        L"RundownInstrumentation6",
        L"RundownInstrumentation7_V1",
        L"RundownInstrumentation8",
        L"RundownInstrumentation9",
        L"RundownInstrumentation10_V1",
        L"RundownInstrumentation11_V1",
        L"RundownInstrumentation12",
        L"RundownInstrumentation13",
        L"RundownInstrumentation14",
        L"RundownInstrumentation15",
        L"RundownInstrumentation16",
        L"RundownInstrumentation17",
        L"RundownInstrumentation18",
        L"RundownInstrumentation19",
        L"RundownInstrumentation20",
        L"RundownInstrumentation21",
        L"RundownInstrumentation22",
        L"RundownInstrumentation23",
        L"RundownInstrumentation24",
        L"RundownInstrumentation25"
    };
    size_t index;

    for (index = 0U; index < sizeof(expected_names) / sizeof(expected_names[0]); ++index) {
        USHORT event_id = (USHORT)(index + 1U);
        UCHAR version =
            (event_id == 7U || event_id == 10U || event_id == 11U) ? 1U : 0U;
        const wchar_t *event_name = NULL;

        if (!comtrace_classify_com_rundown_event(
                &com_rundown_provider,
                event_id,
                version,
                0U,
                &event_name
            ) ||
            event_name == NULL ||
            wcscmp(event_name, expected_names[index]) != 0) {
            fwprintf(stderr, L"COM rundown event %u classification failed\n",
                (unsigned int)event_id);
            return 0;
        }
    }

    {
        const wchar_t *event_name = L"unchanged";

        if (comtrace_classify_com_rundown_event(
                &com_rundown_provider, 7U, 0U, 0U, &event_name) ||
            event_name != NULL ||
            comtrace_classify_com_rundown_event(
                &com_rundown_provider, 10U, 0U, 0U, &event_name) ||
            event_name != NULL ||
            comtrace_classify_com_rundown_event(
                &com_rundown_provider, 11U, 0U, 0U, &event_name) ||
            event_name != NULL ||
            comtrace_classify_com_rundown_event(
                &com_rundown_provider, 1U, 0U, 1U, &event_name) ||
            event_name != NULL ||
            comtrace_classify_com_rundown_event(
                &com_perf_provider, 1U, 0U, 0U, &event_name) ||
            event_name != NULL ||
            comtrace_classify_com_rundown_event(
                &com_rundown_provider, 26U, 0U, 0U, &event_name) ||
            event_name != NULL) {
            fputs("COM rundown event rejection cases failed\n", stderr);
            return 0;
        }
    }

    return 1;
}


static int test_com_runtime_classification(void)
{
    const wchar_t *event_name = NULL;

    if (!comtrace_classify_com_runtime_event(
            &com_runtime_provider, 7U, 0U, 0U, &event_name) ||
        event_name == NULL ||
        wcscmp(event_name, L"PrematureStubRundown") != 0) {
        fputs("COMRuntime PrematureStubRundown classification failed\n", stderr);
        return 0;
    }

    event_name = L"unchanged";
    if (comtrace_classify_com_runtime_event(
            &com_runtime_provider, 7U, 1U, 0U, &event_name) ||
        event_name != NULL ||
        comtrace_classify_com_runtime_event(
            &com_runtime_provider, 7U, 0U, 1U, &event_name) ||
        event_name != NULL ||
        comtrace_classify_com_runtime_event(
            &com_perf_provider, 7U, 0U, 0U, &event_name) ||
        event_name != NULL) {
        fputs("COMRuntime classification rejection failed\n", stderr);
        return 0;
    }

    return 1;
}

static int test_rpc_classification(void)
{
    static const struct {
        USHORT event_id;
        UCHAR opcode;
        const wchar_t *event_name;
        const wchar_t *phase;
    } cases[] = {
        {1U, 2U, L"RpcClientCallStopDiagnostic", L"diagnostic"},
        {2U, 0U, L"RpcServerCall", L"info"},
        {5U, 1U, L"RpcClientCall", L"start"},
        {6U, 1U, L"RpcServerCall", L"start"},
        {7U, 2U, L"RpcClientCall", L"stop"},
        {8U, 2U, L"RpcServerCall", L"stop"},
        {14U, 1U, L"FunctionTrace", L"start"},
        {15U, 2U, L"FunctionTrace", L"stop"},
        {16U, 1U, L"FunctionTraceStart16", L"start"}
    };
    size_t index;

    for (index = 0U; index < sizeof(cases) / sizeof(cases[0]); ++index) {
        const wchar_t *event_name = NULL;
        const wchar_t *phase = NULL;

        if (!comtrace_classify_rpc_event(
                &rpc_provider,
                cases[index].event_id,
                1U,
                cases[index].opcode,
                &event_name,
                &phase
            ) ||
            event_name == NULL ||
            phase == NULL ||
            wcscmp(event_name, cases[index].event_name) != 0 ||
            wcscmp(phase, cases[index].phase) != 0) {
            fwprintf(stderr, L"RPC event %u classification failed\n",
                (unsigned int)cases[index].event_id);
            return 0;
        }
    }

    {
        const wchar_t *event_name = L"unchanged";
        const wchar_t *phase = L"unchanged";

        if (comtrace_classify_rpc_event(
                &rpc_provider, 5U, 0U, 1U, &event_name, &phase) ||
            event_name != NULL ||
            phase != NULL ||
            comtrace_classify_rpc_event(
                &rpc_provider, 5U, 1U, 2U, &event_name, &phase) ||
            event_name != NULL ||
            phase != NULL ||
            comtrace_classify_rpc_event(
                &com_perf_provider, 5U, 1U, 1U, &event_name, &phase) ||
            event_name != NULL ||
            phase != NULL ||
            comtrace_classify_rpc_event(
                &rpc_provider, 14U, 1U, 2U, &event_name, &phase) ||
            event_name != NULL ||
            phase != NULL ||
            comtrace_classify_rpc_event(
                &rpc_provider, 15U, 1U, 1U, &event_name, &phase) ||
            event_name != NULL ||
            phase != NULL ||
            comtrace_classify_rpc_event(
                &rpc_provider, 16U, 1U, 2U, &event_name, &phase) ||
            event_name != NULL ||
            phase != NULL ||
            comtrace_classify_rpc_event(
                &rpc_provider, 999U, 1U, 0U, &event_name, &phase) ||
            event_name != NULL ||
            phase != NULL) {
            fputs("RPC event rejection cases failed\n", stderr);
            return 0;
        }
    }

    return 1;
}

static int test_rpcss_classification(void)
{
    static const struct {
        USHORT event_id;
        const wchar_t *event_name;
    } cases[] = {
        {2U, L"InterfaceRegister"},
        {3U, L"InterfaceUnregister"}
    };
    size_t index;

    for (index = 0U; index < sizeof(cases) / sizeof(cases[0]); ++index) {
        const wchar_t *event_name = NULL;

        if (!comtrace_classify_rpcss_event(
                &rpcss_provider,
                cases[index].event_id,
                1U,
                0U,
                &event_name
            ) ||
            event_name == NULL ||
            wcscmp(event_name, cases[index].event_name) != 0) {
            fwprintf(stderr, L"RPCSS event %u classification failed\n",
                (unsigned int)cases[index].event_id);
            return 0;
        }
    }

    {
        const wchar_t *event_name = L"unchanged";

        if (comtrace_classify_rpcss_event(
                &rpcss_provider, 2U, 0U, 0U, &event_name) ||
            event_name != NULL ||
            comtrace_classify_rpcss_event(
                &rpcss_provider, 2U, 1U, 1U, &event_name) ||
            event_name != NULL ||
            comtrace_classify_rpcss_event(
                &rpc_provider, 2U, 1U, 0U, &event_name) ||
            event_name != NULL ||
            comtrace_classify_rpcss_event(
                &rpcss_provider, 4U, 1U, 0U, &event_name) ||
            event_name != NULL) {
            fputs("RPCSS event rejection cases failed\n", stderr);
            return 0;
        }
    }

    return 1;
}


static int test_com_lifetime_classification(void)
{
    static const GUID lifetime_provider = {
        0x6F3B5E21UL,
        0x7C14U,
        0x4A90U,
        {0x9D, 0x42, 0x81, 0x31, 0x6C, 0xE2, 0xA7, 0x50}
    };
    static const wchar_t *const event_names[] = {
        L"ComObjectCreated",
        L"ComAddRef",
        L"ComRelease",
        L"ComObjectDestroyed"
    };
    size_t index;

    for (index = 0U; index < sizeof(event_names) / sizeof(event_names[0]); ++index) {
        const wchar_t *classified_name = NULL;

        if (!comtrace_classify_com_lifetime_event(
                &lifetime_provider,
                event_names[index],
                &classified_name
            ) ||
            classified_name == NULL ||
            wcscmp(classified_name, event_names[index]) != 0) {
            fwprintf(stderr, L"COM lifetime event %ls classification failed\n",
                event_names[index]);
            return 0;
        }
    }

    {
        const wchar_t *classified_name = L"unchanged";

        if (comtrace_classify_com_lifetime_event(
                &rpc_provider,
                L"ComObjectCreated",
                &classified_name) ||
            classified_name != NULL ||
            comtrace_classify_com_lifetime_event(
                &lifetime_provider,
                L"UnknownLifetimeEvent",
                &classified_name) ||
            classified_name != NULL ||
            comtrace_classify_com_lifetime_event(
                &lifetime_provider,
                L"ComRelease",
                NULL)) {
            fputs("COM lifetime classification rejection cases failed\n", stderr);
            return 0;
        }
    }

    return 1;
}

int main(void)
{
    static const TestCase cases[] = {
        {1U, 0U, 1U, L"Windows_Runtime_ActivateInstance_InProc", L"start"},
        {2U, 0U, 2U, L"Windows_Runtime_ActivateInstance_InProc", L"stop"},
        {5U, 0U, 1U, L"COM_CreateInstance", L"start"},
        {6U, 0U, 2U, L"COM_CreateInstance", L"stop"},
        {7U, 0U, 1U, L"Windows_Runtime_GetActivationFactory_InProc", L"start"},
        {8U, 0U, 2U, L"Windows_Runtime_GetActivationFactory_InProc", L"stop"},
        {9U, 0U, 1U, L"Windows_Runtime_GetActivationFactory_OutOfProc", L"start"},
        {10U, 0U, 2U, L"Windows_Runtime_GetActivationFactory_OutOfProc", L"stop"},
        {11U, 0U, 1U, L"COM_GetClassObject", L"start"},
        {12U, 0U, 2U, L"COM_GetClassObject", L"stop"},
        {25U, 0U, 1U, L"COM_CreateInstance_App", L"start"},
        {26U, 0U, 2U, L"COM_CreateInstance_App", L"stop"},
        {31U, 0U, 1U, L"Windows_Runtime_GetActivationFactory_InprocServerImpl", L"start"},
        {32U, 0U, 2U, L"Windows_Runtime_GetActivationFactory_InprocServerImpl", L"stop"},
        {33U, 0U, 1U, L"Windows_Runtime_ActivateInstance_InprocServerImpl", L"start"},
        {34U, 0U, 2U, L"Windows_Runtime_ActivateInstance_InprocServerImpl", L"stop"},
        {35U, 0U, 1U, L"COM_GetClassFactory_InprocServerImpl", L"start"},
        {36U, 0U, 2U, L"COM_GetClassFactory_InprocServerImpl", L"stop"},
        {37U, 0U, 1U, L"COM_CreateInstance_InprocServerImpl", L"start"},
        {38U, 0U, 2U, L"COM_CreateInstance_InprocServerImpl", L"stop"},
        {39U, 1U, 1U, L"COM_ClientSyncCall", L"start"},
        {40U, 0U, 2U, L"COM_ClientSyncCall", L"stop"},
        {41U, 1U, 1U, L"COM_ClientAsyncCall", L"start"},
        {42U, 0U, 2U, L"COM_ClientAsyncCall", L"stop"},
        {43U, 2U, 1U, L"COM_ServerSyncCall", L"start"},
        {44U, 0U, 2U, L"COM_ServerSyncCall", L"stop"},
        {45U, 1U, 1U, L"COM_ServerAsyncCall", L"start"},
        {46U, 0U, 2U, L"COM_ServerAsyncCall", L"stop"},
        {47U, 0U, 0U, L"COM_FreeUnusedLibrary", L"info"},
        {48U, 0U, 0U, L"COM_ApartmentUninitialize", L"info"},
        {49U, 0U, 0U, L"COM_ApartmentInitialize", L"info"}
    };
    size_t index;
    size_t rejection_count = 0U;

    for (index = 0U; index < sizeof(cases) / sizeof(cases[0]); ++index) {
        const TestCase *test_case = &cases[index];
        UCHAR wrong_version = (UCHAR)(test_case->version + 1U);
        UCHAR wrong_opcode = (UCHAR)(test_case->opcode == 1U ? 2U : 1U);

        if (!run_mapping_case(test_case) ||
            !run_rejection_case(
                &com_perf_provider,
                test_case->event_id,
                wrong_version,
                test_case->opcode) ||
            !run_rejection_case(
                &com_perf_provider,
                test_case->event_id,
                test_case->version,
                wrong_opcode)) {
            return 1;
        }

        rejection_count += 2U;
    }

    if (!run_rejection_case(&other_provider, 5U, 0U, 1U) ||
        !run_rejection_case(&com_perf_provider, 0U, 0U, 1U) ||
        !run_rejection_case(&com_perf_provider, 3U, 0U, 1U) ||
        !run_rejection_case(&com_perf_provider, 4U, 0U, 1U) ||
        !run_rejection_case(&com_perf_provider, 13U, 0U, 1U) ||
        !run_rejection_case(&com_perf_provider, 24U, 0U, 2U) ||
        !run_rejection_case(&com_perf_provider, 27U, 0U, 1U) ||
        !run_rejection_case(&com_perf_provider, 28U, 0U, 2U) ||
        !run_rejection_case(&com_perf_provider, 50U, 0U, 1U) ||
        !run_rejection_case(&com_perf_provider, 55U, 0U, 2U) ||
        !run_rejection_case(&com_perf_provider, 999U, 0U, 1U) ||
        !run_null_argument_cases()) {
        fputs("Unexpected classification for an unsupported event or null argument\n", stderr);
        return 1;
    }

    rejection_count += 11U;

    if (!test_com_rundown_classification() ||
        !test_com_runtime_classification() ||
        !test_rpc_classification() ||
        !test_rpcss_classification() ||
        !test_com_lifetime_classification()) {
        return 1;
    }

    printf("COM, RPC, and rundown event classification tests passed: %zu COM mappings and %zu rejection cases\n",
        sizeof(cases) / sizeof(cases[0]), rejection_count);
    return 0;
}
