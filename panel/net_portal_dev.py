"""设备端认证通道组件的安装脚本（管理员模式直接执行；普通模式用同一内容的签名组件包）。"""
VER = 1
INSTALL = r'''#!/bin/sh
# 安装 / 更新认证通道组件。不改动设备上已有的程序与配置。
set -e
PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH
cat > /usr/sbin/gl-portal.new <<'GL_PORTAL_EOF'
#!/bin/sh
# Guardline · gl-portal —— 公共网络网页认证通道
# 酒店、校园、公共热点要先在网页上登录才能上网；而放行闸要等代理出口确认后才打开，两边互相等待，认证页永远打不开。
# 本程序只在“上级网络已连接、放行闸关闭”时工作：
#   · 另起一个只供认证窗口使用的本地代理（局域网地址:17890），由它直连上级网络，域名用上级网络自己的 DNS；
#   · 防火墙与路由只放行带专用标记的这一个进程；局域网的其他流量照旧被放行闸挡住，AI 服务域名在此通道内一律拒绝；
#   · 只有已登录面板的电脑（有到本机 SSH 的连接）能使用；最长 15 分钟；上网恢复或放行闸打开后立即关闭。
# 状态：http://局域网地址:17891/status.json    控制：/cgi-bin/ctl?start | ?stop | ?check
# 用法：gl-portal run（由 /etc/init.d/guardline-portal 启动）| cleanup | status
VER=1
D=/tmp/gl-portal; W=/tmp/gl-portal/www; R=/tmp/gl-portal/run
MARK=4672592; PREF=19860; PORT=17890; SPORT=17891; TTL=900; NEVER=999999999
OPEN=/tmp/ipguard.open; IPG=/etc/openclash/custom/ipguard.sh
UA='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36'
PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH

log() { logger -t gl-portal "$*"; }
now() { cut -d. -f1 /proc/uptime; }
core_bin() { for c in /etc/openclash/core/clash_meta /etc/openclash/clash /etc/openclash/core/clash; do [ -x "$c" ] && { echo "$c"; return; }; done; }
lan_ip() { ip -4 addr show dev br-lan 2>/dev/null | sed -n 's/.*inet \([0-9.]*\)\/.*/\1/p' | head -1; }
alive() { [ -s "$D/$1.pid" ] && kill -0 "$(cat "$D/$1.pid")" 2>/dev/null; }

# 上级接口：默认路由里优先级最高的实体接口（跳过隧道）
uplink() {
	DEV=$(ip -4 route show default 2>/dev/null | awk '{d="";m=0;for(i=1;i<NF;i++){if($i=="dev")d=$(i+1);if($i=="metric")m=$(i+1)} if(d!=""&&d!~/^(utun|tun|wg|br-lan|lo)/)print m,d}' | sort -n | awk 'NR==1{print $2}')
	UIP=""; [ -n "$DEV" ] && UIP=$(ip -4 addr show dev "$DEV" 2>/dev/null | sed -n 's/.*inet \([0-9.]*\)[\/ ].*/\1/p' | head -1)
	[ -n "$UIP" ]
}
up_dns() {
	for i in $(ubus list 'network.interface.*' 2>/dev/null | sed 's/^network\.interface\.//'); do
		s=$(ifstatus "$i" 2>/dev/null); [ "$(echo "$s" | jsonfilter -e '@.l3_device' 2>/dev/null)" = "$DEV" ] || continue
		{ echo "$s" | jsonfilter -e '@["dns-server"][*]'; echo "$s" | jsonfilter -e '@.inactive["dns-server"][*]'; } 2>/dev/null
	done | grep -E '^[0-9]+(\.[0-9]+){3}$' | sort -u
}

put_status() {   # 状态写成静态文件，由 uhttpd 提供给面板
	left=0; [ "$EXP" -gt 0 ] && left=$((EXP - $(now))); [ $left -lt 0 ] && left=0
	g=closed; [ -f "$OPEN" ] && g=open
	printf '{"app":"gl-portal","v":%s,"state":"%s","gate":"%s","seq":%s,"dev":"%s","ip":"%s","port":%s,"left":%s,"url":"%s"}\n' \
		"$VER" "$STATE" "$g" "$SEQ" "$DEV" "$UIP" "$PORT" "$left" "$URL" > "$W/.s" && mv -f "$W/.s" "$W/status.json"
}
set_state() { [ "$STATE" = "$1" ] || { STATE=$1; log "state=$1 dev=$DEV"; }; put_status; }

# 访问范围：两个端口只收局域网；认证通道再限定为已登录面板的电脑
fence() {
	nft list table inet gl_portal >/dev/null 2>&1 || { CLI=""; nft -f - <<NFT
table inet gl_portal {
	set clients { type ipv4_addr; }
	chain input {
		type filter hook input priority -10; policy accept;
		tcp dport { $PORT, $SPORT } iifname != { "br-lan", "lo" } drop
		iifname "br-lan" tcp dport $PORT ip saddr != @clients reject with tcp reset
	}
}
NFT
	}
	nft list chain inet fw4 input 2>/dev/null | grep -q GL-PORTAL || nft insert rule inet fw4 input iifname br-lan tcp dport "{ $PORT, $SPORT }" accept comment '"GL-PORTAL"' 2>/dev/null
}
clients() {
	sp=$(netstat -tlnp 2>/dev/null | awk '/dropbear|sshd/{n=split($4,a,":");print a[n]}' | sort -u | tr '\n' ' ')
	c=$(netstat -tn 2>/dev/null | awk -v P=" ${sp:-22} " '$6=="ESTABLISHED"{n=split($4,a,":");if(index(P," "a[n]" ")){sub(/:[0-9]+$/,"",$5);sub(/^::ffff:/,"",$5);print $5}}' | grep -E '^[0-9]+(\.[0-9]+){3}$' | sort -u | tr '\n' ',' | sed 's/,$//')
	[ "$c" = "$CLI" ] && return
	{ echo "flush set inet gl_portal clients"; [ -n "$c" ] && echo "add element inet gl_portal clients { $c }"; } | nft -f - 2>/dev/null && CLI=$c
}

pass_on() {      # 只放行带专用标记、且从上级接口出去的流量；保护规则重建后自动补回
	ip rule show pref $PREF 2>/dev/null | grep -q main || ip rule add pref $PREF fwmark $MARK lookup main 2>/dev/null
	nft list table inet mainland_guard >/dev/null 2>&1 && {
		nft list chain inet mainland_guard mg_output 2>/dev/null | grep -q "\"$DEV\".*GL-PORTAL" || {
			drop_tag inet mainland_guard mg_output
			nft insert rule inet mainland_guard mg_output meta mark $MARK oifname "$DEV" counter accept comment '"GL-PORTAL"' 2>/dev/null
		}
	}
	for ch in openclash_output openclash_mangle_output; do
		r=$(nft list chain inet fw4 $ch 2>/dev/null) || continue
		echo "$r" | grep -q GL-PORTAL || nft insert rule inet fw4 $ch meta mark $MARK counter return comment '"GL-PORTAL"' 2>/dev/null
	done
}
drop_tag() { nft -a list chain "$1" "$2" "$3" 2>/dev/null | awk '/GL-PORTAL/{print $NF}' | while read -r h; do nft delete rule "$1" "$2" "$3" handle "$h" 2>/dev/null; done; }
pass_off() {
	while ip rule del pref $PREF 2>/dev/null; do :; done
	drop_tag inet mainland_guard mg_output; drop_tag inet fw4 openclash_output; drop_tag inet fw4 openclash_mangle_output
}

core_on() {
	alive core && [ "$CORE_DEV" = "$DEV/$UIP" ] && return 0
	core_off; B=$(core_bin); L=$(lan_ip); [ -n "$B" ] && [ -n "$L" ] || return 1
	mkdir -p $R; ln -sf "$B" $D/gl-portal-core
	NS=$(up_dns | sed 's/.*/"&"/' | tr '\n' ',' | sed 's/,$//')
	[ -n "$NS" ] || { gw=$(ip -4 route show default dev "$DEV" | awk '{for(i=1;i<NF;i++)if($i=="via"){print $(i+1);exit}}'); NS="\"${gw:-114.114.114.114}\", \"114.114.114.114\""; }
	cat > $R/config.yaml <<Y
mode: rule
log-level: silent
ipv6: false
allow-lan: true
find-process-mode: "off"
interface-name: "$DEV"
routing-mark: $MARK
profile: { store-selected: false, store-fake-ip: false }
dns: { enable: true, ipv6: false, enhanced-mode: redir-host, use-system-hosts: false, default-nameserver: [$NS], nameserver: [$NS] }
listeners:
  - { name: portal, type: mixed, listen: $L, port: $PORT, udp: false }
rules:
  - DOMAIN-KEYWORD,anthropic,REJECT
  - DOMAIN-KEYWORD,claude,REJECT
  - DOMAIN-KEYWORD,openai,REJECT
  - DOMAIN-KEYWORD,chatgpt,REJECT
  - DOMAIN-SUFFIX,oaistatic.com,REJECT
  - DOMAIN-SUFFIX,oaiusercontent.com,REJECT
  - DOMAIN-SUFFIX,sora.com,REJECT
  - DOMAIN-KEYWORD,gemini,REJECT
  - DOMAIN-KEYWORD,antigravity,REJECT
  - IP-CIDR,$L/24,REJECT,no-resolve
  - NETWORK,UDP,REJECT
  - MATCH,DIRECT
Y
	pass_on
	GOMEMLIMIT=48MiB GOGC=40 start-stop-daemon -S -b -m -p $D/core.pid -c 0:65534 -x $D/gl-portal-core -- -d $R -f $R/config.yaml
	i=0
	while [ $i -lt 20 ]; do
		netstat -tln 2>/dev/null | grep -q "$L:$PORT " && { CORE_DEV="$DEV/$UIP"; return 0; }
		sleep 1; i=$((i+1)); alive core || break
	done
	log "core start failed"; core_off; return 1
}
core_off() {
	[ -s $D/core.pid ] && {
		p=$(cat $D/core.pid); kill "$p" 2>/dev/null; i=0
		while kill -0 "$p" 2>/dev/null && [ $i -lt 3 ]; do sleep 1; i=$((i+1)); done
		kill -9 "$p" 2>/dev/null
	}
	rm -f /tmp/gl-portal/core.pid; CORE_DEV=""; pass_off
}

# 探测：online=已能上网；portal=被引导到认证页；blocked=没有响应（多半需要手动输入认证地址）
one() { curl -s -m 5 -A "$UA" -o "$R/b$1" -w '%{http_code} %{redirect_url}' -x "http://$(lan_ip):$PORT" "$2" > "$R/r$1" 2>/dev/null; }
code() { cut -d' ' -f1 "$R/r$1" 2>/dev/null; }
probe() {
	for n in 1 2 3; do : > $R/b$n; : > $R/r$n; done
	one 1 http://connect.rom.miui.com/generate_204 & a=$!
	one 2 http://captive.apple.com/hotspot-detect.html & b=$!
	one 3 http://www.msftconnecttest.com/connecttest.txt & c=$!
	wait $a $b $c
	RES=online; NEWURL=""
	# 有的认证系统专门放行某一家的检测网址，所以不能只看一个：被引导的不少于正常的，就按需要认证处理
	ok=0; bad=0
	if [ "$(code 1)" = 204 ]; then ok=$((ok+1)); : > $R/r1; fi
	if [ "$(code 3)" = 200 ] && grep -q '^Microsoft Connect Test' $R/b3; then ok=$((ok+1)); : > $R/r3; fi
	if [ "$(code 2)" = 200 ] && grep -qi '<title>Success</title>' $R/b2; then ok=$((ok+1)); : > $R/r2; fi
	for n in 1 2 3; do case "$(code $n)" in 30?|200|401|403|511) bad=$((bad+1)) ;; esac; done
	[ $ok -gt $bad ] && return
	RES=blocked
	for n in 1 3 2; do
		case "$(code $n)" in
			30?) RES=portal; [ -n "$NEWURL" ] || NEWURL=$(cut -d' ' -f2- $R/r$n) ;;
			200|401|403|511) RES=portal ;;
		esac
	done
	NEWURL=$(printf %s "$NEWURL" | grep -E '^https?://' | tr -cd "A-Za-z0-9:/?&=._~%+#,;@!*()-" | cut -c1-900)
}

serve() {        # 状态页：一个静态文件，加一个只认三个固定词的开关
	L=$(lan_ip); [ -n "$L" ] || return
	alive web && [ "$WEB_IP" = "$L" ] && return
	alive web && kill "$(cat $D/web.pid)"; WEB_IP=$L
	start-stop-daemon -S -b -m -p $D/web.pid -x /usr/sbin/uhttpd -- -f -h $W -x /cgi-bin -T 10 -n 3 -p "$L:$SPORT"
}

cleanup() {
	core_off; alive web && kill "$(cat $D/web.pid)"
	nft delete table inet gl_portal 2>/dev/null; drop_tag inet fw4 input
	rm -rf /tmp/gl-portal
}

run() {
	umask 022; rm -rf /tmp/gl-portal/run; mkdir -p $W/cgi-bin $R
	cat > $W/cgi-bin/ctl <<'C'
#!/bin/sh
case "$QUERY_STRING" in start|stop|check) echo "$QUERY_STRING" > /tmp/gl-portal/req; r=true ;; *) r=false ;; esac
printf 'Content-Type: application/json\r\nCache-Control: no-store\r\n\r\n{"ok":%s}\n' "$r"
C
	chmod 755 $W/cgi-bin/ctl; rm -f /tmp/gl-portal/req
	STATE=idle; SEQ=0; EXP=0; URL=""; DEV=""; UIP=""; CORE_DEV=""; KEY=""; NEXT=0; GOOD=0; BACK=30; FORCE=0; WEB_IP=""; CLI="-"
	core_off; trap 'cleanup; exit 0' TERM INT
	log "ready v$VER"
	while :; do
		serve
		req=""; [ -f $D/req ] && { req=$(cat $D/req); rm -f /tmp/gl-portal/req; }
		[ "$req" = start ] && { FORCE=1; EXP=0; GOOD=0; NEXT=0; BACK=30; URL=""; core_off; STATE=idle; }
		# 放行闸开着：说明已经能正常上网，这里什么都不做
		if [ -f "$OPEN" ] && [ $FORCE = 0 ]; then
			[ "$STATE" = open ] || { core_off; EXP=0; URL=""; GOOD=0; BACK=30; NEXT=0; uplink; set_state open; }
			sleep 3; continue
		fi
		fence; clients
		if ! uplink; then
			[ "$STATE" = idle ] || { core_off; EXP=0; URL=""; }
			KEY=""; FORCE=0; set_state idle; sleep 3; continue
		fi
		t=$(now)
		# 换了网络：重新开始
		if [ "$KEY" != "$DEV/$UIP" ]; then KEY="$DEV/$UIP"; core_off; EXP=0; URL=""; GOOD=0; BACK=30; NEXT=$((t+2)); set_state idle; fi
		[ "$STATE" = open ] && set_state idle
		case "$req" in
			stop) core_off; EXP=0; URL=""; FORCE=0; NEXT=$NEVER; set_state stopped ;;
			check) [ $NEXT = $NEVER ] || NEXT=0 ;;
		esac
		[ $EXP -gt 0 ] && [ "$t" -ge $EXP ] && { core_off; EXP=0; URL=""; FORCE=0; NEXT=$NEVER; set_state expired; }
		if [ "$t" -lt $NEXT ]; then [ -n "$CORE_DEV" ] && pass_on; put_status; sleep 1; continue; fi

		# 已能上网、等放行闸打开：催促出口核验；多次仍未打开就隔一段时间再重新探测
		if [ $GOOD -ge 2 ] && [ $GOOD -lt 6 ]; then
			[ -x $IPG ] && $IPG >/dev/null 2>&1
			GOOD=$((GOOD+1)); NEXT=$(($(now)+5)); continue
		elif [ $GOOD -ge 6 ]; then
			GOOD=0; NEXT=$((t+BACK)); BACK=$((BACK*2)); [ $BACK -gt 300 ] && BACK=300; continue
		fi

		if ! core_on; then NEXT=$((t+20)); set_state nocore; continue; fi
		pass_on; probe; t=$(now)
		if [ "$RES" = online ]; then
			GOOD=$((GOOD+1)); URL=""; FORCE=0
			case "$STATE" in portal|blocked|done) set_state done ;; *) set_state online; GOOD=2 ;; esac
			[ $GOOD -ge 2 ] && { core_off; EXP=0; }       # 认证完成后多留一次探测的时间，让“登录成功”页面显示完
			NEXT=$((t+2))
		else
			GOOD=0; BACK=30; [ -n "$NEWURL" ] && URL=$NEWURL
			[ $EXP -gt 0 ] || { EXP=$((t+TTL)); SEQ=$((SEQ+1)); }
			# 偶尔一次没响应，不改变已经确认的“需要认证”
			[ "$STATE" = portal ] && [ "$RES" = blocked ] || set_state "$RES"
			NEXT=$((t+3))
		fi
		put_status
	done
}

case "$1" in
	run) run ;;
	cleanup) cleanup ;;
	status) cat $W/status.json 2>/dev/null ;;
	*) echo "usage: gl-portal run|cleanup|status" ;;
esac
GL_PORTAL_EOF
cat > /etc/init.d/guardline-portal.new <<'GL_PORTAL_EOF'
#!/bin/sh /etc/rc.common
# Guardline · 公共网络网页认证通道（说明见 /usr/sbin/gl-portal）
START=98
STOP=10
USE_PROCD=1

start_service() {
	procd_open_instance
	procd_set_param command /usr/sbin/gl-portal run
	procd_set_param respawn 3600 10 0
	procd_close_instance
}

stop_service() {
	/usr/sbin/gl-portal cleanup
}
GL_PORTAL_EOF
sh -n /usr/sbin/gl-portal.new
chown 0:0 /usr/sbin/gl-portal.new /etc/init.d/guardline-portal.new
chmod 755 /usr/sbin/gl-portal.new /etc/init.d/guardline-portal.new
sync
mv -f /usr/sbin/gl-portal.new /usr/sbin/gl-portal
mv -f /etc/init.d/guardline-portal.new /etc/init.d/guardline-portal
touch /etc/sysupgrade.conf
for f in /usr/sbin/gl-portal /etc/init.d/guardline-portal; do grep -qxF "$f" /etc/sysupgrade.conf || echo "$f" >> /etc/sysupgrade.conf; done
/etc/init.d/guardline-portal enable
/etc/init.d/guardline-portal restart >/dev/null 2>&1 </dev/null || true
[ -x /usr/sbin/gl-audit ] && ( /usr/sbin/gl-audit code >/dev/null 2>&1 & ) || true
sync
echo "GL_PORTAL_OK"
echo "RPC_CAPSULE_OK"
'''
