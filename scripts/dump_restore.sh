#!/system/bin/sh
# dump_restore.sh — 分区备份/恢复（实验前后的安全带）
#
# 必须在 uid0 进程内直接 open/read 块设备（exec 会掉 euid）。
# 用法：
#   sh dump_restore.sh dump   <partition> [tag]
#   sh dump_restore.sh restore <partition> <img>
#   sh dump_restore.sh verify <partition> <img>
#
# 产物目录：/data/local/tmp/partbak
# 纪律：只对本计划允许写入的分区（misc qmcs persist devinfo uefivarstore）做 restore。

set -u
DIR=/data/local/tmp/partbak
mkdir -p "$DIR"

cmd="${1:-}"
part="${2:-}"
tag="${3:-$(date +%Y%m%d-%H%M%S)}"

die() { echo "ERROR: $*"; exit 1; }

node_of() { echo "/dev/block/by-name/$1"; }

case "$cmd" in
  dump)
    [ -n "$part" ] || die "用法: dump <partition> [tag]"
    node=$(node_of "$part"); [ -e "$node" ] || die "无此分区: $node"
    out="$DIR/$part.before.$tag.img"
    sz=$(blockdev --getsize64 "$node" 2>/dev/null || echo 0)
    [ "$sz" -gt 0 ] || die "无法读取分区大小: $node"
    echo "READ  $part size=$sz -> $out"
    dd if="$node" of="$out" bs=4096 count=$(( (sz + 4095) / 4096 )) 2>/dev/null || die "dd 读失败"
    sha256sum "$out" | tee -a "$DIR/sha256.txt"
    ;;
  restore)
    [ -n "$part" ] && [ -n "${3:-}" ] || die "用法: restore <partition> <img>"
    img="$3"; [ -f "$img" ] || die "备份文件不存在: $img"
    node=$(node_of "$part"); [ -e "$node" ] || die "无此分区: $node"
    echo "RESTORE $part <- $img"
    dd if="$img" of="$node" bs=4096 2>/dev/null || die "dd 写失败"
    echo "VERIFY:"
    dd if="$node" of="$DIR/$part.after.img" bs=4096 count=$(( ($(stat -c %s "$img") + 4095) / 4096 )) 2>/dev/null
    sha256sum "$img" "$DIR/$part.after.img"
    ;;
  verify)
    [ -n "$part" ] && [ -n "${3:-}" ] || die "用法: verify <partition> <img>"
    img="$3"; node=$(node_of "$part")
    cur="$DIR/$part.current.img"
    dd if="$node" of="$cur" bs=4096 count=$(( ($(stat -c %s "$img") + 4095) / 4096 )) 2>/dev/null
    echo "写前/当前:"; sha256sum "$img" "$cur"
    ;;
  *)
    die "用法: dump|restore|verify"
    ;;
esac

echo "DONE. 备份目录: $DIR"