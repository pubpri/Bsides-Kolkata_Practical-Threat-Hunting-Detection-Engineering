/*
   BsidesLab - ARTEX (agentic AI attack framework) YARA rules
   Markers from the published ARTEX detection packs:
     MalwareMustDie MMD-0072-2026, ThreatDefence ARTEX hunting guide (Nov 2026).
   ARTEX itself leaves few stable file artefacts - the agents choose names at
   run time - so these rules key on the markers operators' agents left behind.
*/

rule ARTEX_WebShell_Markers
{
    meta:
        description = "Web shell or dropped file carrying ARTEX agent markers"
        author      = "BsidesLab workshop"
        reference   = "https://blog.malwaremustdie.org/2026/11/mmd-072-2026-artex-detection-signature.html"
        mitre       = "T1505.003"
        scenario    = "artex"
        rule_type   = "detection"
        scope       = "Web roots (C:\\inetpub, /var/www), upload folders, DB OUTFILE targets"
    strings:
        $m1 = "ARTX_PERSIST_OK" ascii wide
        $m2 = "### ARTX-AGENT" ascii wide
        $m3 = "X-ARTX-KEY" ascii wide nocase
    condition:
        filesize < 512KB and any of them
}

rule ARTEX_Probe_Artifacts
{
    meta:
        description = "ARTEX write/control probe markers left in staging folders and test files"
        author      = "BsidesLab workshop"
        reference   = "https://threatdefence.com/article/artex-agentic-attack-framework-detection-hunting"
        mitre       = "T1074.001"
        scenario    = "artex"
        rule_type   = "detection"
        scope       = "C:\\ProgramData, C:\\Windows\\Temp, /tmp, web roots"
    strings:
        $p1 = "ARTEX_WRITE_PROBE" ascii wide
        $p2 = "artex_control_marker_zz9q" ascii wide
        $p3 = /ARTEX-PROBE-[0-9]{4}/ ascii wide
        $p4 = /artex-probe-[0-9]{5}/ ascii wide
    condition:
        filesize < 5MB and any of them
}

rule HUNT_PHP_Request_Parameter_Handler
{
    meta:
        description = "HUNTING rule: PHP file that reads request parameters. Matches most legitimate PHP apps too - use it to build a list to triage, never as an alert"
        author      = "BsidesLab workshop"
        mitre       = "T1505.003"
        scenario    = "artex"
        rule_type   = "hunt"
        scope       = "Web roots"
    strings:
        $php = "<?php" ascii nocase
        $g1  = "$_GET[" ascii
        $g2  = "$_POST[" ascii
        $g3  = "$_REQUEST[" ascii
    condition:
        filesize < 200KB and $php and any of ($g*)
}
