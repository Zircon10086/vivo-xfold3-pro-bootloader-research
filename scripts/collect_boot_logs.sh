#!/system/bin/sh
# collect_boot_logs.sh — 只读收集启动链日志分区（设备回连后执行）
#
# 前提：已取得临时 root（CVE-2026-99491），且当前进程 euid=0（本脚本需在 uid0 进程内
#       直接 open/read 块设备；exec 会掉 euid，所以不要在脚本里嵌套 su/adb shell 调用）。
# 用法（在 uid0 的 shell 里）：sh /data/local/tmp/collect_boot_logs.sh
# 产物：/data/local/tmp/bootlogs/<partition>.img + sha256 + strings 摘要
# 安全性：全程只读，不写任何分区。

set -u
OUT=/data/local/tmp/bootlogs
mkdir -p "$OUT"

# 只读候选：启动链日志 / 上次启动信息 / 引导命令块
PARTS="logfs logdump xbl_sc_logs xbl_ramdump_a misc devinfo"
for p in $PARTS; do
  node="/dev/block/by-name/$p"
  if [ ! -e "$node" ]; then
    echo "MISSING $p"
    continue
  fi
  sz=$(blockdev --getsize64 "$node" 2>/dev/null || echo 0)
  echo "READ $p size=$sz"
  dd if="$node" of="$OUT/$p.img" bs=4096 count=$(( (sz + 4095) / 4096 )) 2>/dev/null
  sha256sum "$OUT/$p.img" >> "$OUT/sha256.txt"
  # 抽取可读字符串，便于直接检索验签/加载关键字
  strings -a -n 6 "$OUT/$p.img" > "$OUT/$p.txt" 2>/dev/null || true
done

echo "--- keyword hits (ABL / auth / hash / verify / fail) ---"
grep -a -i -E "abl|auth|hash|verif|fail|unlock|secure" "$OUT"/*.txt 2>/dev/null \
  | sed -e 's/[[:cntrl:]]//g' | head -200 > "$OUT/keywords.txt"
wc -l "$OUT"/*.txt "$OUT"/keywords.txt 2>/dev/null
echo "DONE. pull with: adb pull $OUT"