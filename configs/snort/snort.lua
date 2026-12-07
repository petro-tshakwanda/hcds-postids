-- Snort 3 configuration for the HCD-S Post-IDS campaigns (Snort 3.12.2.0, LibDAQ 3.0.27).
-- Usage (from the repository root, inside the container):
--   snort -c configs/snort/snort.lua --daq pcap -r <file.pcap> -A alert_json -l <outdir> -k none
-- The stock configuration installed with Snort is loaded first; only the settings below differ.
-- Rules: $HCDS_RULES/snort/snort3-community.rules (Community Rules frozen at image build time and
-- fingerprinted in $HCDS_RULES/RULES.lock) plus Snort's built-in decoder/inspector rules.

SNORT_ETC  = os.getenv('SNORT_ETC')  or '/usr/local/etc/snort'
HCDS_RULES = os.getenv('HCDS_RULES') or '/opt/hcds/rules'

include(SNORT_ETC .. '/snort.lua')

-- LibDAQ is built with dynamic modules (pcap, afpacket, ...) installed here
daq = { module_dirs = { os.getenv('SNORT_DAQ_DIR') or '/usr/local/lib/daq' } }

HOME_NET = 'any'
EXTERNAL_NET = 'any'

ips =
{
    enable_builtin_rules = true,
    variables = default_variables,
    include = HCDS_RULES .. '/snort/snort3-community.rules',
}

-- inspect complete HTTP bodies and identify file types / signatures of transferred files
http_inspect = { request_depth = -1, response_depth = -1 }
file_policy = { enable_type = true, enable_signature = true }

alert_json =
{
    file = true,
    fields = 'timestamp pkt_num proto src_addr src_port dst_addr dst_port gid sid rev msg action',
}
