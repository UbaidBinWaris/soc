package io.github.ubaidbinwaris.soc.load

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The sample lines are from real reports of Android 17. */
class ReportParsersTest {
    @Test
    fun `reads what each app cost on battery`() {
        val report =
            ReportParsers.batteryUse(
                """
                9,0,i,uid,10166,com.android.chrome
                9,hsp,1,0,"0"
                9,h,0,+r,wr=1,Bl=100
                9,0,l,bt,0,7200000,40459,40459,40459,1798571981276,0,0,3000,-1,-1,0
                9,10166,l,cpu,1593,5440,0
                9,10166,l,st,26252,0,0,0,0,0,14207
                9,10166,l,nt,5,7,7441324,118141,0,0,5659,1960,0,0,0,0,0,0,1,2,6619494,72478,0,0,5006,1540
                9,10166,l,awl,9000,4000
                9,10166,l,wua,*walarm*:one,3
                9,10166,l,wua,*walarm*:two,4
                9,10166,l,fgs,1200,1
                9,10166,l,jb,"com.example/.Job,with comma",834,3,102,1
                """
                    .trimIndent()
                    .lineSequence(),
                backgroundShare = mapOf(10166 to 0.5),
            )

        assertEquals(7_200_000, report.periodMs)
        assertEquals(
            BatteryUse(
                cpuMs = 7033,
                backgroundCpuMs = 3516,
                onScreenMs = 26252,
                foregroundServiceMs = 1200,
                heldAwakeMs = 9000,
                wakeUps = 7,
                jobRuns = 3,
                receivedBytes = 5 + 7441324,
                sentBytes = 7 + 118141,
                countedBackgroundBytes = 1 + 2 + 6619494 + 72478,
            ),
            report.byUid[10166],
        )
    }

    @Test
    fun `counts apps that work through a service, which Android does not call background`() {
        val use =
            ReportParsers.batteryUse(
                    sequenceOf(
                        "9,10234,l,awl,23122,0",
                        "9,10234,l,st,0,292058,0,0,0,0,878",
                        "9,10234,l,nt,0,0,5000,600,0,0,9,9,0,0,0,0,0,0,0,0,0,0,0,0,0,0",
                    ),
                    backgroundShare = emptyMap(),
                )
                .byUid
                .getValue(10234)

        assertEquals(23122, use.heldAwakeMs)
        assertEquals(5600, use.backgroundBytes)
        assertEquals(0, use.copy(onScreenMs = 1).backgroundBytes)
    }

    @Test
    fun `without a split only counts processor time that normal use cannot explain`() {
        val report =
            ReportParsers.batteryUse(
                sequenceOf(
                    "9,10001,l,cpu,5000,1000,0",
                    "9,10002,l,cpu,5000,1000,0",
                    "9,10002,l,st,60000,0,0,0,0,0,0",
                ),
                backgroundShare = emptyMap(),
            )

        assertEquals(6000L, report.byUid[10001]?.backgroundCpuMs)
        assertEquals(0L, report.byUid[10002]?.backgroundCpuMs)
    }

    @Test
    fun `finds the part of processor use that was off screen`() {
        val share =
            ReportParsers.backgroundCpuShare(
                """
                  Estimated power use (mAh):
                    cpu: 0.00449 apps: 0.00446 duration: 2m 41s 710ms
                  UID u0a199: 0.00584 fg: 0.0000940 (2m 16s 442ms) bg: 0.00000800
                      screen=0.00569 cpu=0.000200 cpu:fg=0.0000500 cpu:bg=0.00000800 cpu:fgs=0.0000520
                      (on battery, screen on) screen=0.00569 cpu=0.000154 cpu:fg=0.000154
                  UID 1000: 0.00195 bg: 0.00195
                      cpu=0.00195 cpu:bg=0.00195
                  UID u0a50: 0.1 ( cpu=0.1 )
                """
                    .trimIndent()
                    .prependIndent("  ")
                    .lineSequence()
            )

        assertEquals(0.75, share.getValue(10199), 1e-9)
        assertEquals(1.0, share.getValue(1000), 1e-9)
        assertNull(share[10050])
    }

    @Test
    fun `lists running processes with their owner, state and memory`() {
        val processes =
            ReportParsers.processes(
                """
ACTIVITY MANAGER RUNNING PROCESSES (dumpsys activity processes)
  All known processes:
  *APP* UID 10213 ProcessRecord{74ab67f 3941:com.google.android.ext.services/u0a213}
    user #0 uid=10213 gids={50213, 20213, 9997}
    lastActivityTime=-10s747ms    startUpTime=-10s884ms    startElapsedTime=-1h2m10s884ms
    lastRss=52MB lastCachedRss=0.00
    curProcState=19 mRepProcState=19 setProcState=19 lastStateTime=-10s791ms
  *PERS* UID 1000 ProcessRecord{1e11f55 3481:com.android.dynsystem/1000}
    lastPss=1.5GB lastSwapPss=0.00
    curProcState=0 mRepProcState=0
  *APP* UID 99012 ProcessRecord{1e11f55 77:com.android.chrome:sandboxed_process0:a.b.C:7/u0a166i12}
    curProcState=4 mRepProcState=4
  *APP* UID 10500 ProcessRecord{1e11f55 0:not.started/u0a500}
    curProcState=20
  Process LRU list (sorted by oom_adj, 60 total, non-act at 5, non-svc at 5):
    PERS #59: sys      F/ /PER  LCMNFUATI  t: 0 669:system/1000 (fixed)
        state: cur=PER  set=PER  lastRss=9GB lastCachedRss=0.00
       curProcState=2 curCapability=LCMNFUATI
                """
                    .lineSequence()
            )

        assertEquals(
            listOf(
                RunningProcess(
                    3941,
                    10213,
                    "com.google.android.ext.services",
                    ProcessState.PAUSED,
                    52L shl 20,
                    3_730_884,
                ),
                RunningProcess(
                    3481,
                    1000,
                    "com.android.dynsystem",
                    ProcessState.ALWAYS_ON,
                    3L shl 29,
                    0,
                ),
                RunningProcess(
                    77,
                    10166,
                    "com.android.chrome:sandboxed_process0:a.b.C:7",
                    ProcessState.FOREGROUND_SERVICE,
                    0,
                    0,
                ),
            ),
            processes,
        )
    }

    @Test
    fun `keeps the latest use of each kind of personal data`() {
        val uses =
            ReportParsers.dataUse(
                """
  Uid u0a206:
    state=cch
    Package com.google.android.gms:
      COARSE_LOCATION (allow): 
      FINE_LOCATION (allow): 
        network_location_provider=[
          Access: [fg-s] 2026-12-30 00:18:57.813 (-2m5s85ms)
        ]
        com.google.android.gms.gcm=[
          Access: [bg-s] 2026-12-30 00:19:39.580 (-23s318ms) duration=+4ms
        ]
      WAKE_LOCK (allow): 
        null=[
          Access: [fg-s] 2026-12-30 00:19:33.698 (-1s200ms) duration=+4ms
        ]
      READ_CONTACTS (allow): 
        null=[
          Access: [top-s] 2026-12-30 00:19:02.732 (-1d2m)
          Reject: [bg-s] 2026-12-30 00:19:02.732 (-1s)
        ]
  Uid u0a7:
    Package com.example:
      CAMERA: mode=ignore
      RECORD_AUDIO (allow): 
        null=[
          Access: [top-tp] 2026-12-30 00:19:02.732 (-5s)
        ]
                """
                    .lineSequence()
            )

        assertEquals(
            mapOf(
                10206 to
                    listOf(
                        DataUse(DataKind.LOCATION, 23_318, whileClosed = true),
                        DataUse(DataKind.CONTACTS, 86_520_000, whileClosed = false),
                    )
            ),
            uses,
        )
    }

    @Test
    fun `understands the ways Android writes an app's number`() {
        assertEquals(10213, ReportParsers.parseUid("u0a213"))
        assertEquals(1000, ReportParsers.parseUid("1000"))
        assertEquals(1_510_001, ReportParsers.parseUid("u15a1"))
        assertEquals(1_501_000, ReportParsers.parseUid("u15s1000"))
        assertNull(ReportParsers.parseUid("com.example"))
    }

    @Test
    fun `survives text it does not know`() {
        val junk = sequenceOf("", "9,x,l", "9,10001,l,cpu", "  *APP* what", "Access: [", "  UID :")
        assertTrue(ReportParsers.processes(junk).isEmpty())
        assertTrue(ReportParsers.dataUse(junk).isEmpty())
        assertTrue(ReportParsers.backgroundCpuShare(junk).isEmpty())
        assertEquals(0, ReportParsers.batteryUse(junk, emptyMap()).periodMs)
    }
}
