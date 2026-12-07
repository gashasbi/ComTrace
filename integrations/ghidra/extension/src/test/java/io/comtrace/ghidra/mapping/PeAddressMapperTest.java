package io.comtrace.ghidra.mapping;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class PeAddressMapperTest {
    @Test
    void matchesWindowsPathsWithoutCaseOrSeparatorSensitivity() {
        assertTrue(PeAddressMapper.sameFile("C:/Program Files/Sample/Sample.exe",
            "c:\\program files\\sample\\sample.exe"));
    }

    @Test
    void doesNotMatchDifferentFilesWithSameBaseName() {
        assertFalse(PeAddressMapper.sameFile("C:/one/sample.exe", "C:/two/sample.exe"));
    }

    @Test
    void parsesOnlyNonNegativeUnsignedRvasRepresentableAsPositiveLong() {
        assertEquals(4096L, PeAddressMapper.parseUnsigned("4096"));
        assertEquals(0L, PeAddressMapper.parseUnsigned("0"));
        assertTrue(PeAddressMapper.parseUnsigned("-1") < 0L);
        assertTrue(PeAddressMapper.parseUnsigned("not-a-number") < 0L);
    }
}
