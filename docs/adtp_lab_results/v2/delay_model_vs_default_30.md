| scenario | goodput b->n (Δ%) | nb p99 ms | overhead | stall ms | qdrop | qmean ms | jain | flags |
|---|---|---|---|---|---|---|---|---|
| rand5-bulk | 16.78->16.51 (-1.6%) | - | 1.088->1.106 | 144->140 | 0->0 | 9.3->9.9 | - | gp- ov- [qms-] |
| rand2-interactive | 0.08->0.08 (+0.0%d) | 82->39 | 1.329->1.666 | 129->97 | 0->0 | 0.0->0.0 | - | ov- p99+ p999+ stall+  |
| rand10-interactive | 0.08->0.08 (-0.0%) | 118->106 | 1.536->1.729 | 182->155 | 0->0 | 0.0->0.0 | - | ov- p99+ p999+  |
| ge-short-interactive | 0.08->0.08 (+0.0%) | 99->93 | 1.415->1.666 | 155->144 | 0->0 | 0.0->0.0 | - | ov- p99+  |
| rtt300-clean-bulk | 12.78->13.05 (+2.1%d) | - | 1.130->1.096 | 638->638 | 203->200 | 21.6->21.3 | - | gp+ ov+  |
| rtt300-rand3-bulk | 10.12->9.80 (-3.1%) | - | 1.184->1.225 | 702->690 | 120->43 | 4.2->4.7 | - | ov- qdrop+  |
| rtt600-rand2-bulk | 4.06->3.85 (-5.4%) | - | 1.123->1.226 | 1204->1266 | 0->0 | 1.8->2.0 | - | gp- ov-  |
| rtt600-rand2-interactive | 0.08->0.08 (-0.1%) | 948->978 | 1.322->1.382 | 735->758 | 0->0 | 0.0->0.0 | - | ov-  |
| reorder5-bulk | 18.89->18.74 (-0.8%) | - | 1.018->1.026 | 31->31 | 0->0 | 10.8->10.5 | - |  [gp- ov-] |
| jitter-reorder-rand2-bulk | 11.35->11.34 (-0.0%) | - | 1.058->1.049 | 521->410 | 0->0 | 2.3->1.8 | - | stall+  |
| bw2-shallow-queue-bulk | 1.87->1.87 (+0.2%d) | - | 1.080->1.080 | 149->176 | 84->95 | 6.4->6.6 | - | stall- [qdrop- qms-] |
| flows-20k-rand5 | 1.58->1.58 (-0.1%) | 179->218 | 1.220->1.495 | 464->464 | 0->0 | 0.1->0.1 | - | ov-  |
| flows-2k-ge | 0.16->0.16 (+0.0%) | 143->133 | 1.211->1.266 | 524->515 | 0->0 | 0.0->0.0 | - | ov-  |
| mix-interactive+bulk-rand3 | 16.96->16.86 (-0.6%) | 105->86 | 1.081->1.101 | 126->85 | 0->0 | 3.4->3.4 | - | ov- p99+ p999+ stall+ [gp-] |
| mix-interactive+bulk-ge | 17.04->17.08 (+0.2%) | 157->145 | 1.087->1.084 | 230->216 | 28->0 | 2.8->2.8 | - | p99+  |
| combo-rtt200-ge-jitter-bw5 | 4.03->4.12 (+2.2%) | - | 1.162->1.135 | 534->483 | 147->160 | 29.2->27.5 | - | gp+ ov+  |
| combo-lossy-wifi-interactive | 0.08->0.08 (+0.3%) | 295->292 | 1.516->1.665 | 460->416 | 0->0 | 0.0->0.0 | - | ov-  |
| bw-rise-2-20-bulk | 9.54->9.07 (-5.0%d) | - | 1.018->1.017 | 121->121 | 25->25 | 21.8->18.9 | - | gp-  |
| loss-onset-clean-rand10-interactive | 0.08->0.08 (+0.0%d) | 122->96 | 1.320->1.614 | 194->144 | 0->0 | 0.0->0.0 | - | ov- p99+ p999+ stall+  |
| outage-1s-interactive | 0.08->0.08 (+0.0%d) | 924->924 | 1.725->1.640 | 1062->1062 | 0->0 | 0.0->0.0 | - | ov+  |
| outage-3s-rand2-interactive | 0.08->0.08 (+0.0%) | 2927->2925 | 1.883->1.941 | 3064->3063 | 0->0 | 0.0->0.0 | - | ov-  |
| asym-down50-up1-lossy-ack-download | 41.70->42.36 (+1.6%) | - | 1.066->1.048 | 126->99 | 0->0 | 0.1->0.0 | - | gp+ ov+ stall+  |
| asym-duplex-up2-down20-ge | 16.69->16.93 (+1.4%) | 188->169 | 1.113->1.093 | 244->232 | 8->11 | 0.0->0.0 | - | ov+  |
| x-rand5-long | 17.50->17.56 (+0.3%) | - | 1.070->1.072 | 182->182 | 0->0 | 15.0->16.5 | - |  [ov- qms-] |
| x-rtt300-clean-long | 18.16->18.47 (+1.7%d) | - | 1.036->1.025 | 638->638 | 393->199 | 58.6->44.5 | - | gp+ qdrop+ qms+  |
| x-rtt600-clean-long | 8.99->9.00 (+0.0%d) | - | 1.133->1.128 | 2559->1558 | 3364->3181 | 64.3->64.3 | - | stall+  |
| x-jitter30-long | 15.89->15.85 (-0.3%) | - | 1.036->1.025 | 238->210 | 944->480 | 23.6->21.1 | - | qdrop+  |
| x-rand5-interactive | 0.08->0.08 (+0.0%) | 106->66 | 1.372->1.694 | 182->117 | 0->0 | 0.0->0.0 | - | ov- p99+ p999+ stall+  |
| x-rtt300-rand3-interactive | 0.08->0.08 (-0.1%) | 463->541 | 1.396->1.310 | 412->580 | 0->0 | 0.0->0.0 | - | p99- p999- stall- ov+  |
| x-rtt300-ge-interactive | 0.08->0.08 (-0.2%) | 602->610 | 1.477->1.521 | 657->836 | 0->0 | 0.0->0.0 | - | ov-  |
| x-ge-heavy-interactive | 0.08->0.08 (+0.1%) | 356->361 | 1.913->1.940 | 677->635 | 0->0 | 0.0->0.0 | - | ov-  |
| x-video2m-rand3 | 2.00->2.00 (-0.0%) | 78->85 | 1.260->1.164 | 91->117 | 0->0 | 0.0->0.0 | - | p99- p999- stall- ov+  |
| x-video8m-rand3 | 7.99->7.99 (-0.0%) | 95->100 | 1.149->1.171 | 126->130 | 0->0 | 0.3->0.3 | - | p99- ov-  |
| x-video16m-rand3 | 15.99->15.98 (-0.1%) | 121->195 | 1.142->1.074 | 124->137 | 0->0 | 1.9->2.2 | - | p99- p999- ov+ [stall-] |
| x-video18m-rand5 | 17.52->17.58 (+0.3%) | 878->769 | 1.069->1.071 | 183->192 | 0->0 | 14.9->16.6 | - | p99+ p999+ [ov- qms-] |
| x-video4m-rtt300-rand3 | 3.97->3.97 (-0.1%) | 854->890 | 1.154->1.315 | 483->477 | 0->0 | 0.0->0.0 | - | p99- ov-  |
| x-video1.8m-bw2-rand3 | 1.78->1.79 (+0.6%) | 425->221 | 1.054->1.050 | 233->181 | 10->1 | 24.0->10.2 | - | p99+ p999+ stall+ qms+  |
| x-flows-200k-rand5 | 5.32->5.30 (-0.3%) | 412->447 | 1.178->1.378 | 1256->1240 | 0->0 | 2.5->3.3 | - | ov-  |
| x-flows-100k-rtt300-rand3 | 0.54->0.54 (+0.2%) | 1685->1653 | 1.125->1.476 | 6336->6279 | 0->0 | 0.2->0.4 | - | ov-  |
| x-flows-20k-rtt300-rand3 | 0.32->0.32 (+0.0%) | 877->849 | 1.201->1.516 | 2321->2356 | 0->0 | 0.0->0.0 | - | ov-  |
| x-mix-inter+bulk-rtt300-rand3 | 15.98->15.82 (-1.0%) | 663->689 | 1.086->1.096 | 508->526 | 159->170 | 15.8->15.3 | - |  [ov-] |
| x-mix-inter+bulk-rand3-long | 17.75->17.74 (-0.1%) | 90->81 | 1.055->1.057 | 128->97 | 0->0 | 11.2->11.3 | - | p99+ stall+ [ov-] |
| x-mix-video4m+bulk-rand3 | 13.92->13.91 (-0.1%) | 173->176 | 1.061->1.084 | 109->105 | 0->0 | 13.5->13.8 | - | ov-  |
| x-bw-rise-5-20-long | 14.56->14.35 (-1.4%d) | - | 1.014->1.014 | 147->147 | 14->14 | 24.4->21.1 | - |  [gp-] |
| x-bw-rise-5-20-rand2-long | 13.92->13.84 (-0.6%) | - | 1.035->1.035 | 187->183 | 12->11 | 18.4->17.4 | - |  [gp-] |
| x-bw-rise-5-20-rtt300-long | 13.08->13.02 (-0.5%d) | - | 1.022->1.025 | 722->722 | 228->357 | 30.2->29.3 | - | qdrop- [gp- ov-] |
| x-loss-phases-interactive | 0.08->0.08 (+0.0%d) | 219->215 | 1.470->1.690 | 399->404 | 0->0 | 0.0->0.0 | - | ov-  |
| v2-shared2-bw2-bulk | 2.03->2.10 (+3.1%d) | - | 1.031->1.232 | 269->1247 | 143->1843 | 37.9->77.4 | 0.995->0.996 | ov- stall- qdrop- qms- gp+  |
| v2-shared4-bw5-bulk | 5.52->5.59 (+1.2%d) | - | 1.037->1.216 | 296->1118 | 383->3432 | 39.4->67.7 | 0.981->0.992 | ov- stall- qdrop- qms-  |
| v2-shared2-rtt300-clean-bulk | 18.44->18.83 (+2.1%d) | - | 1.113->1.113 | 706->705 | 1074->1407 | 21.0->17.4 | 0.879->0.905 | qdrop- gp+ [ov-] |
| v2-shared2-rand5-bulk | 18.69->18.96 (+1.4%) | - | 1.075->1.076 | 215->223 | 0->0 | 19.5->17.7 | 0.994->0.989 |  [jain-] |
| v2-shared2-stagger-bw5-bulk | 5.41->6.44 (+19.2%d) | - | 1.060->1.023 | 439->255 | 273->76 | 40.7->35.1 | 0.997->0.961 | jain- gp+ ov+ stall+ qdrop+  |
| v2-shared-cbr-bg-bw5-bulk | 3.00->3.02 (+0.6%d) | - | 1.021->1.017 | 149->156 | 9->9 | 33.6->32.9 | - |  [stall-] |
| v2-policer-20m-64k-bulk | 18.23->17.99 (-1.3%d) | - | 1.033->1.030 | 74->74 | 184->190 | 6.1->5.6 | - |  [gp- qdrop-] |
| v2-burst-jitter-reorder-interactive | 0.08->0.08 (+0.2%) | 315->245 | 1.139->1.136 | 432->347 | 0->0 | 0.0->0.0 | - | p99+  |
| v2-handshake-loss15-short | 6.44->6.20 (-3.8%) | - | 1.392->1.452 | 84->81 | 0->0 | 0.0->0.0 | - | ov-  |
| v2-short-bulk-200k-rand3 | 7.98->7.50 (-6.0%) | - | 1.100->1.191 | 60->62 | 0->0 | 0.0->0.0 | - | gp- ov-  |
| v2-short-bulk-1m-rand3 | 14.45->12.43 (-14.0%) | - | 1.127->1.313 | 103->102 | 0->0 | 3.0->3.7 | - | gp- ov-  |
| v2-short-bulk-500k-rtt300-rand3 | 1.90->1.90 (-0.2%) | - | 1.132->1.294 | 675->673 | 0->0 | 0.0->0.0 | - | ov-  |

### Summary
- Scenarios compared: 108
- Material regressions (95% CI + floor): 37
  - REG rand5-bulk: gp- ov-
  - REG rand2-interactive: ov-
  - REG rand10-interactive: ov-
  - REG ge-short-interactive: ov-
  - REG rtt300-rand3-bulk: ov-
  - REG rtt600-rand2-bulk: gp- ov-
  - REG rtt600-rand2-interactive: ov-
  - REG bw2-shallow-queue-bulk: stall-
  - REG flows-20k-rand5: ov-
  - REG flows-2k-ge: ov-
  - REG mix-interactive+bulk-rand3: ov-
  - REG combo-lossy-wifi-interactive: ov-
  - REG bw-rise-2-20-bulk: gp-
  - REG loss-onset-clean-rand10-interactive: ov-
  - REG outage-3s-rand2-interactive: ov-
  - REG x-rand5-interactive: ov-
  - REG x-rtt300-rand3-interactive: p99- p999- stall-
  - REG x-rtt300-ge-interactive: ov-
  - REG x-ge-heavy-interactive: ov-
  - REG x-video2m-rand3: p99- p999- stall-
  - REG x-video8m-rand3: p99- ov-
  - REG x-video16m-rand3: p99- p999-
  - REG x-video4m-rtt300-rand3: p99- ov-
  - REG x-flows-200k-rand5: ov-
  - REG x-flows-100k-rtt300-rand3: ov-
  - REG x-flows-20k-rtt300-rand3: ov-
  - REG x-mix-video4m+bulk-rand3: ov-
  - REG x-bw-rise-5-20-rtt300-long: qdrop-
  - REG x-loss-phases-interactive: ov-
  - REG v2-shared2-bw2-bulk: ov- stall- qdrop- qms-
  - REG v2-shared4-bw5-bulk: ov- stall- qdrop- qms-
  - REG v2-shared2-rtt300-clean-bulk: qdrop-
  - REG v2-shared2-stagger-bw5-bulk: jain-
  - REG v2-handshake-loss15-short: ov-
  - REG v2-short-bulk-200k-rand3: gp- ov-
  - REG v2-short-bulk-1m-rand3: gp- ov-
  - REG v2-short-bulk-500k-rtt300-rand3: ov-
- Minor significant regressions (95% CI only): 16
- Material improvements (95% CI + floor): 27
- Bulk single-conn mean % of bound: 83.2% -> 82.8%
- Non-bulk mean p99 / overhead: 520.2 ms / 1.312 -> 512.5 ms / 1.400
- Shared-bottleneck mean q_mean / qdrop / Jain: 32.0 ms / 314 / 0.969 -> 41.4 ms / 1128 / 0.969
