// SPDX-License-Identifier: CC0-1.0
// Selected web-shell detection from NSA Cybersecurity's Mitigating-Web-Shells.
// https://github.com/nsacyber/Mitigating-Web-Shells/blob/master/core.webshell_detection.yara
// Adapted from phpInImage (credited to Vlad), hiddenFunctionality and chr_obfuscation.
// Upstream license: https://github.com/nsacyber/Mitigating-Web-Shells/blob/master/LICENSE.md
rule community_php_in_image : medium {
    strings:
        $php_tag = "<?php" nocase
        $gif = {47 49 46 38 ?? 61}
        $jfif = {ff d8 ff e? 00 10 4a 46 49 46}
        $png = {89 50 4e 47 0d 0a 1a 0a}
        $jpeg = {ff d8 ff e0 ?? ?? 4a 46 49 46}
    condition:
        $php_tag and ($gif at 0 or $jfif at 0 or $png at 0 or $jpeg at 0)
}

rule community_php_chr_obfuscation : medium {
    strings:
        $php_tag = "<?php" nocase
        $sequence = /(chr\([0-9]{1,3}\)[ \t]*\.[ \t]*){3}chr\([0-9]{1,3}\)/ nocase
    condition:
        $php_tag and $sequence
}
