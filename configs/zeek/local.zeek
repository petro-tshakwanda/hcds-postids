# Zeek 8.0.10 policy for the engine campaign: the default `local` site policy plus
# the file-analysis frameworks below. A native positive is any notice.log or
# signatures.log entry attributable to the object's connection.
@load local
@load base/frameworks/files
@load base/frameworks/notice
@load base/frameworks/signatures
@load frameworks/files/hash-all-files
# Not loaded, so that results do not depend on the network at replay time:
#   frameworks/files/detect-MHR (live DNS queries to the Team Cymru hash registry)
# Not loaded, to save disk: policy/frameworks/files/extract-all-files (files.log is kept)
redef ignore_checksums = T;
