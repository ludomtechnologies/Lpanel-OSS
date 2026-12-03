rule lpanel_php_input_execution : high detect_only {
    strings:
        $php = "<?php" nocase
        $exec = /\b(eval|system|shell_exec|passthru|exec)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)\s*\[/ nocase
    condition:
        $php and $exec
}

rule lpanel_php_obfuscation : medium {
    strings:
        $php = "<?php" nocase
        $decode = /\beval\s*\(\s*(base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(/ nocase
    condition:
        $php and $decode
}

rule lpanel_php_injected_loader : medium {
    strings:
        $php = "<?php" nocase
        $decoding = /\b(base64_decode|gzinflate)\s*\(/ nocase
        $write = /\bfile_put_contents\s*\(/ nocase
        $dynamic_include = /\b(include|require)(_once)?\s*\(?\s*\$[a-z_]/ nocase
    condition:
        $php and all of ($decoding, $write, $dynamic_include)
}

rule lpanel_crypto_miner : medium {
    strings:
        $xmrig = "XMRig" nocase
        $stratum = "stratum+tcp://" nocase
        $randomx = "randomx" nocase
    condition:
        $xmrig and ($stratum or $randomx)
}

rule lpanel_cron_remote_code : medium cron {
    strings:
        $fetch_and_run = /\b(curl|wget)[^\r\n]{0,512}\|\s*(\/usr\/bin\/|\/bin\/)?(bash|sh)\b/
    condition:
        $fetch_and_run
}

rule lpanel_ssh_forced_command : low ssh {
    strings:
        $forced = /(^|\n)[ \t]*command="[^"\r\n]{1,512}"[^\r\n]{0,512}[ \t](ssh-(rsa|ed25519)|ecdsa-sha2-nistp[0-9]+)[ \t]/
    condition:
        $forced
}
