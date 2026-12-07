# Positive control (NOT part of the evaluated configuration), see configs/snort/control.rules.
signature hcds-control-gif {
  ip-proto == tcp
  http-reply-header /.*[cC]ontent-[tT]ype: *image\/gif/
  event "HCDS-CONTROL GIF response"
}
