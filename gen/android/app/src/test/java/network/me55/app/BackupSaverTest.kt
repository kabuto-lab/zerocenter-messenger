package network.me55.app

import org.junit.Assert.*
import org.junit.Test

class BackupSaverTest {
    /** `free_name` in src/gui/backup_ipc.rs makes the first two. */
    @Test
    fun onlyOurOwnFileNamesAreAccepted() {
        for (name in listOf("ME55-2026-12-25.me55backup", "ME55-2026-12-25-2.me55backup")) {
            assertTrue(name, BackupSaver.NAME.matches(name))
        }
        for (name in listOf(
            "", "identity.json", "../ME55-2026-12-25.me55backup", "ME55-2026-12-25.me55backup/../../files/x",
            "ME55-2026-12-25.me55backup\n", "/data/ME55-2026-12-25.me55backup"
        )) {
            assertFalse(name, BackupSaver.NAME.matches(name))
        }
    }
}
