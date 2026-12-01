#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

#include "etl_archive.h"
#include "archive_reader.h"

static void print_usage(void)
{
    wprintf(L"ComTraceArchive - create and validate portable trace archives\n\n");
    wprintf(L"Convert a Windows ETL trace into a portable CTRA archive.\n\n");
    wprintf(L"Create an archive\n");
    wprintf(L"  Convert a captured ETL trace into a CTRA file. The source ETL is not changed.\n");
    wprintf(L"  Run these examples from the folder containing ComTraceArchive.exe.\n");
    wprintf(L"  & \".\\ComTraceArchive.exe\" \".\\capture.etl\" \".\\capture.ctra\"\n");
    wprintf(L"  & \".\\ComTraceArchive.exe\" \"C:\\Traces\\capture.etl\" \"C:\\Traces\\capture.ctra\"\n\n");
    wprintf(L"Inspect and validate an archive\n");
    wprintf(L"  Check the complete archive structure, event records, completion footer,\n");
    wprintf(L"  and CRC-32 checksum when one is present. This is a strict validation.\n");
    wprintf(L"  The command reports event and buffer counts plus trace metadata.\n");
    wprintf(L"  It fails if the archive is incomplete, malformed, truncated, or has an\n");
    wprintf(L"  invalid checksum or unexpected trailing data. The archive is not changed.\n");
    wprintf(L"  & \".\\ComTraceArchive.exe\" --inspect \".\\capture.ctra\"\n\n");
    wprintf(L"Recover readable records\n");
    wprintf(L"  Scan a damaged or incomplete archive and report complete records that\n");
    wprintf(L"  can still be read. Recovery stops at the first invalid or incomplete\n");
    wprintf(L"  record, footer, or checksum. The report includes the recovered record\n");
    wprintf(L"  count, stop offset, and reason. Recovery is read-only: it does not\n");
    wprintf(L"  repair, rewrite, or create another archive. A successful scan does not\n");
    wprintf(L"  mean the original archive is complete or fully valid.\n");
    wprintf(L"  & \".\\ComTraceArchive.exe\" --recover \".\\damaged.ctra\"\n\n");
    wprintf(L"Other options\n");
    wprintf(L"  --help       Show this guide.\n");
    wprintf(L"  --version    Show program version information.\n\n");
    wprintf(L"Input and output\n");
    wprintf(L"  Create:  input.etl  -> output.ctra\n");
    wprintf(L"  Inspect: input.ctra (strict validation; read-only)\n");
    wprintf(L"  Recover: input.ctra (best-effort read-only scan; no repaired file)\n\n");
    wprintf(L"Use double quotes around file paths that contain spaces. For the full\n");
    wprintf(L"archive format and compatibility details, see docs/CTRA_FORMAT.md.\n");
}

static int inspect_archive(const wchar_t *path)
{
    COMTRACE_ARCHIVE_READER reader;
    COMTRACE_ARCHIVE_EVENT event;
    COMTRACE_ARCHIVE_READER_STATUS status;
    ULONGLONG events_read = 0ULL;

    ZeroMemory(&reader, sizeof(reader));
    ZeroMemory(&event, sizeof(event));

    status = comtrace_archive_reader_open(&reader, path);
    if (status != COMTRACE_ARCHIVE_READER_SUCCESS) {
        fwprintf(
            stderr,
            L"Archive open failed. Status: %u Win32 error: %lu.\n",
            (unsigned int)status,
            (unsigned long)reader.win32_error
        );
        comtrace_archive_reader_close(&reader);
        return EXIT_FAILURE;
    }

    for (;;) {
        status = comtrace_archive_reader_next(&reader, &event);
        if (status == COMTRACE_ARCHIVE_READER_END) {
            break;
        }

        if (status != COMTRACE_ARCHIVE_READER_SUCCESS) {
            if (status == COMTRACE_ARCHIVE_READER_CHECKSUM_MISMATCH) {
                fwprintf(stderr, L"Archive CRC32 validation failed.\n");
            } else {
                fwprintf(
                    stderr,
                    L"Archive read failed. Status: %u Win32 error: %lu.\n",
                    (unsigned int)status,
                    (unsigned long)reader.win32_error
                );
            }
            comtrace_archive_event_destroy(&event);
            comtrace_archive_reader_close(&reader);
            return EXIT_FAILURE;
        }

        if (events_read == UINT64_MAX) {
            fwprintf(stderr, L"Archive event count overflow.\n");
            comtrace_archive_event_destroy(&event);
            comtrace_archive_reader_close(&reader);
            return EXIT_FAILURE;
        }

        ++events_read;
        comtrace_archive_event_destroy(&event);
    }

    wprintf(L"ComTraceArchive 0.4.0\n");
    wprintf(L"Archive: %ls\n\n", path);
    wprintf(L"Archive validation: PASS\n");
    wprintf(L"Events read: %llu\n", (unsigned long long)events_read);
    wprintf(L"Events lost: %lu\n", (unsigned long)reader.footer.events_lost);
    wprintf(L"Buffers read: %lu\n", (unsigned long)reader.footer.buffers_read);
    wprintf(L"Buffers written: %lu\n", (unsigned long)reader.footer.buffers_written);
    wprintf(L"Buffers lost: %lu\n", (unsigned long)reader.footer.buffers_lost);
    wprintf(L"Trace clock type: %lu\n", (unsigned long)reader.footer.trace_clock_type);
    wprintf(L"Pointer size: %lu\n", (unsigned long)reader.footer.pointer_size);
    if (reader.footer.checksum_present) {
        wprintf(
            L"Checksum: CRC32 %ls (0x%08lx)\n",
            reader.footer.checksum_valid ? L"valid" : L"invalid",
            (unsigned long)reader.footer.checksum
        );
    } else {
        wprintf(L"Checksum: not present (CTRA version 1)\n");
    }

    comtrace_archive_reader_close(&reader);
    return EXIT_SUCCESS;
}


static const wchar_t *recovery_stop_reason_name(
    COMTRACE_ARCHIVE_RECOVERY_STOP_REASON reason
)
{
    switch (reason) {
    case COMTRACE_ARCHIVE_RECOVERY_STOP_NONE:
        return L"none";
    case COMTRACE_ARCHIVE_RECOVERY_STOP_FOOTER_MISSING:
        return L"footer missing";
    case COMTRACE_ARCHIVE_RECOVERY_STOP_FOOTER_TRUNCATED:
        return L"footer truncated";
    case COMTRACE_ARCHIVE_RECOVERY_STOP_FOOTER_INVALID:
        return L"footer invalid";
    case COMTRACE_ARCHIVE_RECOVERY_STOP_RECORD_HEADER_TRUNCATED:
        return L"record header truncated";
    case COMTRACE_ARCHIVE_RECOVERY_STOP_RECORD_PAYLOAD_TRUNCATED:
        return L"record payload truncated";
    case COMTRACE_ARCHIVE_RECOVERY_STOP_RECORD_INVALID:
        return L"record invalid";
    case COMTRACE_ARCHIVE_RECOVERY_STOP_TRAILING_DATA:
        return L"trailing data";
    case COMTRACE_ARCHIVE_RECOVERY_STOP_CHECKSUM_INVALID:
        return L"checksum invalid";
    default:
        return L"unknown";
    }
}

static int recover_archive(const wchar_t *path)
{
    COMTRACE_ARCHIVE_READER reader;
    COMTRACE_ARCHIVE_EVENT event;
    COMTRACE_ARCHIVE_READER_STATUS status;
    const COMTRACE_ARCHIVE_RECOVERY_INFO *info;

    ZeroMemory(&reader, sizeof(reader));
    ZeroMemory(&event, sizeof(event));

    status = comtrace_archive_reader_open_recovery(&reader, path);
    if (status != COMTRACE_ARCHIVE_READER_SUCCESS) {
        fwprintf(
            stderr,
            L"Archive recovery open failed. Status: %u Win32 error: %lu.\n",
            (unsigned int)status,
            (unsigned long)reader.win32_error
        );
        comtrace_archive_reader_close(&reader);
        return EXIT_FAILURE;
    }

    for (;;) {
        status = comtrace_archive_reader_next(&reader, &event);
        if (status == COMTRACE_ARCHIVE_READER_END) {
            break;
        }

        if (status != COMTRACE_ARCHIVE_READER_SUCCESS) {
            fwprintf(
                stderr,
                L"Archive recovery read failed. Status: %u Win32 error: %lu.\n",
                (unsigned int)status,
                (unsigned long)reader.win32_error
            );
            comtrace_archive_event_destroy(&event);
            comtrace_archive_reader_close(&reader);
            return EXIT_FAILURE;
        }

        comtrace_archive_event_destroy(&event);
    }

    info = comtrace_archive_reader_get_recovery_info(&reader);
    if (info == NULL) {
        fwprintf(stderr, L"Archive recovery information is unavailable.\n");
        comtrace_archive_reader_close(&reader);
        return EXIT_FAILURE;
    }

    wprintf(L"ComTraceArchive 0.4.0\n");
    wprintf(L"Archive: %ls\n\n", path);
    wprintf(
        L"Records recovered: %llu\n",
        (unsigned long long)info->records_recovered
    );
    wprintf(
        L"Stop offset: %llu\n",
        (unsigned long long)info->stop_offset
    );
    wprintf(
        L"Stop reason: %ls\n",
        recovery_stop_reason_name(info->stop_reason)
    );

    comtrace_archive_reader_close(&reader);
    return EXIT_SUCCESS;
}
int wmain(int argc, wchar_t **argv)
{
    if (argc == 2 && wcscmp(argv[1], L"--help") == 0) {
        print_usage();
        return EXIT_SUCCESS;
    }

    if (argc == 2 && wcscmp(argv[1], L"--version") == 0) {
        wprintf(L"ComTraceArchive 0.4.0\n");
        return EXIT_SUCCESS;
    }

    if (argc == 3 && wcscmp(argv[1], L"--inspect") == 0) {
        return inspect_archive(argv[2]);
    }

    if (argc == 3 && wcscmp(argv[1], L"--recover") == 0) {
        return recover_archive(argv[2]);
    }

    if (argc != 3) {
        print_usage();
        return EXIT_FAILURE;
    }

    return comtrace_archive_etl(argv[1], argv[2]);
}
