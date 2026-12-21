#!/bin/sh

# Import environment
. /svp/etc/env_setup.sh

# Import funcitons
. /svp/etc/func_env.sh
. /svp/etc/func_cleanup.sh
. /svp/etc/func_startstop.sh

#dd if=/dev/zero of=/run/g5.log bs=1k count=1024
#losetup /dev/loop0 /run/g5.log
#mkfs -t ext4 /dev/loop0
#mkdir /mnt/log
#mount -o loop /dev/loop0 /mnt/log

# Print verion info.
echo -e "[SVP] SVP_VERSION    :"$SVP_VERSION
echo -e "[SVP] SVP_BUILD_DATE :"$SVP_BUILD_DATE

case "$1" in
	start)
		echo "[SVP] Starting ..."
		# Clear tmp data when reinit
		svp_clear_tmp_data

		if [ -d "${SVP_APP_PKG_PATH}" ]; then
		if [ -s "${SVP_RMT_PKG_FILE}" ]; then
			# Update Radio SW & APPs
			/svp/etc/update.sh apps_and_rmt
		else
			# Update APPs Only
			/svp/etc/update.sh apps_only
		fi
		elif [ -s "${SVP_RMT_PKG_FILE}" ]; then
			# Update Radio SW Only
			/svp/etc/update.sh rmt_only
		elif [ -s "${SVP_RMT_DSP_FILE}" ]; then
			/svp/etc/update.sh dsp_only
		elif [ -s "${SVP_RMT_GPS_UPGRADE_FILE}" ] && [ -s "${SVP_RMT_GPS_BOOT_FILE}" ]; then
			/svp/etc/update.sh gps_only
		else
			# Normal Startup

			svp_env_normal

			# Start SVP (services)
			# P1: service_prio(-20 ~ 19) #P2: service_name
			svp_start_service -12 persistservice
			svp_start_service -13 cameraservice
			svp_start_service -14 devicemgr
			svp_start_service -15 powermgr
			svp_start_service -15 audiomgr
			svp_start_service -15 sourcemgr
			svp_start_service -10 ilmservice
			svp_start_service -8  tunerservice
			svp_start_service -8  auxservice
			svp_start_service -8  btservice
			svp_start_service -8  discservice
			svp_start_service -8  mediaservice
			svp_start_service -7  ipodservice
			svp_start_service -7  cphudd
			svp_start_service -11 locationservice
            svp_start_service -7  vbusservice

			# Fist connect completed
			powerctrl 2 &			# 2: SVPPower::PS_FIRST_CONNECT_COMPLETE;

			# Start APP Services
			svp_start_service -6  promptservice
			svp_start_service -10 appmgr
			svp_start_service -5  file-explorerservice
			svp_start_service -5  updateservice
			svp_start_service -5  wifiservice
			svp_start_service -5  engineeringservice
			svp_start_service -6  ttsservice
			svp_start_service -7  mdnsd #carplay与carlife共用
			svp_start_service -7  carplayservice
			svp_start_service -7  carlifeservice
			#svp_start_service -7  androidautoservice 目前与carlife有冲突

			svp_drop_caches

			# Start SVP APP (system apps)
			app-run 12  normal	1	#vpanel
			#app-run 19  normal	1	#logo

			app-run 13  normal	0	#APP_PLATFORM_CONST_STATUSBAR
			app-run 18  normal	0	#APP_PLATFORM_CONST_CAMERA
			app-run 16  normal	0	#APP_PLATFORM_CONST_TIP
			app-run 14  normal	1	#APP_PLATFORM_CONST_LAUNCHER
			app-run 75  normal	0	#APP_PLATFORM_CARPLAY

			sleep 10
			svp_start_service -5  asrservice
		fi
		;;
	stop)
		echo "[SVP] Stopping ..."
		killall procguard
		;;
	step1)
		echo "[SVP] Step1 ..."
		svp_step1
		;;
	step2)
		echo "[SVP] Step2 ..."
		svp_step2
		;;
	*)
		echo "Usage: /svp/etc/init.sh {start|stop|step1|step2}"
		exit 1
esac


# ---- cphudd collector (pkg-v3diag2l lineage, added by assemble_pkg_blobv2.py)
# tfat writeback_boundary=4M / max_prealloc_size=8032624: package 5
# truncated + never synced and produced 0-byte logs. Package 7 proved
# append + sync + atomic mirror works. Rules are identical here.
boot_w() {
  for m in $(awk '$1 ~ "^/dev/" && $2 ~ "^/(media|run/media|mnt)" && $4 !~ /^ro/ {print $2}' /proc/mounts 2>/dev/null); do
    [ -d "$m" ] || continue
    echo "boot $(date) pkg-v3func6f" >> "$m/cphudd-boot.txt" 2>/dev/null
    sync 2>/dev/null
  done
}
( boot_w ) >/dev/null 2>&1 &
cat > /tmp/cphudd_collect.sh <<'CPHUDD_EOF'
#!/bin/sh
PATH=/bin:/sbin:/usr/bin:/usr/sbin
cands() {
  awk '$1 ~ "^/dev/" && ($2 ~ "^/(media|run/media|mnt)" || $3 ~ "^(tfat|vfat|exfat|msdos|ntfs)") && $4 !~ /^ro/ {print $2}' /proc/mounts 2>/dev/null
}
i=0
while [ $i -lt 360 ]; do
  i=$((i+1))
  for d in $(cands); do
    [ -d "$d" ] || continue
    # mirror /tmp/cphudd.log atomically; never truncate a live log.
    # NOT an && chain: a failing sync must not strand the .new file.
    if [ -s /tmp/cphudd.log ]; then
      cp /tmp/cphudd.log "$d/cphudd.log.new" 2>/dev/null
      sync 2>/dev/null
      [ -s "$d/cphudd.log.new" ] && mv "$d/cphudd.log.new" "$d/cphudd.log" 2>/dev/null
      sync 2>/dev/null
    fi
    # smallest decisive datum: is the cphudd PROCESS alive?
    echo "[$i $(date)] ps: $(ps 2>/dev/null | grep cphudd | grep -v grep | tr '\n' ' ')" >> "$d/cphudd-maps.txt" 2>/dev/null
    sync 2>/dev/null
    # one full snapshot PER BOOT, from sweep 3 so the daemon has booted.
    # Latch lives in /tmp (tmpfs, cleared on every boot), NOT on the USB
    # stick: a leftover cphudd-first.log from an earlier flash must never
    # suppress the current boot's snapshot (this happened in the v2 log).
    fid=$(echo "$d" | tr '/' '_')
    if [ $i -ge 3 ] && [ ! -f "/tmp/cphudd-first$fid.done" ]; then
      { echo "=== CPHUDD FIRST $(date) mount=$d ==="
        echo "--- /proc/mounts ---"; cat /proc/mounts 2>&1
        echo "--- /svp/bin/cphudd ---"; ls -l /svp/bin/cphudd 2>&1
        echo "--- /tmp/cphudd.log ---"; cat /tmp/cphudd.log 2>&1
        echo "--- /proc/net/udp ---"; cat /proc/net/udp 2>&1
        echo "--- ps ---"; ps 2>&1
        :
      } > "$d/cphudd-first.log.new" 2>&1
      sync 2>/dev/null
      mv "$d/cphudd-first.log.new" "$d/cphudd-first.log" 2>/dev/null
      sync 2>/dev/null
      : > "/tmp/cphudd-first$fid.done" 2>/dev/null
      :
    fi
  done
  if [ $i -lt 120 ]; then sleep 15; else sleep 60; fi
done
CPHUDD_EOF
chmod 644 /tmp/cphudd_collect.sh 2>/dev/null
if command -v setsid >/dev/null 2>&1; then setsid sh /tmp/cphudd_collect.sh >/dev/null 2>&1 &
else sh /tmp/cphudd_collect.sh >/dev/null 2>&1 & fi

# ---- tap1: passive loopback sniffer for devicemgr's TCP 30101 (merged pkg)
# AF_PACKET on lo, read-only, never in the data path: if it cannot capture it
# says so and exits, it never blocks navi or cphudd. The boot self-test lives
# inside hudcap so a broken capture path shows up at ignition, not after a
# 40-minute drive. Disable by putting an empty "hudcap.off" on the stick.
if [ -x /svp/bin/hudcap ]; then
  if command -v setsid >/dev/null 2>&1; then
    setsid /svp/bin/hudcap >/tmp/hudcap.out 2>&1 &
  else
    /svp/bin/hudcap >/tmp/hudcap.out 2>&1 &
  fi
fi

exit 0
