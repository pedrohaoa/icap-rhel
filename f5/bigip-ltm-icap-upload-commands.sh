#!/usr/bin/env bash
set -euo pipefail

# -----------------------------------------------------------------------------
# F5 BIG-IP LTM configuration for selective ICAP REQMOD upload scanning
# Project: OPSWAT MetaDefender ICAP Server PoC
#
# Run from BIG-IP bash with a user allowed to execute tmsh.
# The script creates missing objects and modifies existing objects.
# It does not use iApps. Most objects are applied with tmsh create/modify;
# only the iRule is loaded through a one-object tmsh merge fragment because
# BIG-IP tmsh does not reliably accept multi-line iRule Tcl via bash arguments.
#
# Replace the TEST-NET values below in a private copy before applying to a lab
# or production BIG-IP.
# -----------------------------------------------------------------------------

SCRIPT_VERSION="2026-05-18-v15-validated-upload-rules"
echo "# f5-bigip-ltm-icap-upload-commands ${SCRIPT_VERSION}"

command -v tmsh >/dev/null 2>&1 || {
    echo "ERROR: tmsh not found. Run this script on a BIG-IP system." >&2
    exit 1
}

# -----------------------------------------------------------------------------
# Public/example values. Override with environment variables if needed:
#   APP_NODE_IP=10.10.10.10 ICAP_NODE_IP=10.10.20.20 VIP_IP=10.10.30.30 ./f5-bigip-ltm-icap-upload-commands.sh
# -----------------------------------------------------------------------------
APP_NODE_IP="${APP_NODE_IP:-192.0.2.10}"
ICAP_NODE_IP="${ICAP_NODE_IP:-192.0.2.20}"
VIP_IP="${VIP_IP:-192.0.2.100}"
APP_PORT="${APP_PORT:-80}"
ICAP_PORT="${ICAP_PORT:-1344}"
VIP_PORT="${VIP_PORT:-80}"

HOST_DEV="${HOST_DEV:-upload-dev.example.invalid}"
HOST_TEST="${HOST_TEST:-upload-test.example.invalid}"
HOST_UAT="${HOST_UAT:-upload-uat.example.invalid}"
HOST_PREPROD="${HOST_PREPROD:-upload-preprod.example.invalid}"
MONITOR_HOST="${MONITOR_HOST:-upload-app.example.invalid}"
ICAP_PROFILE_URI="${ICAP_PROFILE_URI:-icap://${ICAP_NODE_IP}:${ICAP_PORT}/OMSScanReq-AV}"
RECREATE_NON_INTERNAL_VS_ICAP="${RECREATE_NON_INTERNAL_VS_ICAP:-0}"

# Object names. Keep these public-safe and generic for the repository.
DG_HOST_POOL_MAP="/Common/dg_upload_host_pool_map"
DG_URI_PREFIXES="/Common/dg_upload_uri_prefixes"
DG_REQ_MIMES="/Common/dg_upload_allowed_request_mimes"
DG_FILE_EXTS="/Common/dg_upload_allowed_file_exts"
DG_FILE_MIMES="/Common/dg_upload_allowed_file_mimes"

MON_APP="/Common/mon_upload_app_http_health"
MON_ICAP="/Common/mon_mdicapsrv_icap_options"

NODE_APP="/Common/node_upload_app_svc01"
NODE_ICAP="/Common/node_mdicapsrv_svc01"

POOL_APP_DEV="/Common/pool_upload_app_dev_http"
POOL_APP_TEST="/Common/pool_upload_app_test_http"
POOL_APP_UAT="/Common/pool_upload_app_uat_http"
POOL_APP_PREPROD="/Common/pool_upload_app_preprod_http"
POOL_APP_DEFAULT="/Common/pool_upload_app_default_http"
POOL_ICAP="/Common/pool_mdicapsrv_icap"

PROF_TCP_UPLOAD="/Common/prof_tcp_upload_lan"
PROF_TCP_ICAP="/Common/prof_tcp_icap_lan"
PROF_HTTP="/Common/prof_http_upload_icap"
PROF_ICAP="/Common/prof_icap_reqmod_mdicapsrv"
PROF_REQADAPT="/Common/prof_reqadapt_upload_icap"

RULE_UPLOAD="/Common/irule_upload_icap_reqmod"
VS_ICAP="/Common/vs_icap_reqmod_internal"
VS_UPLOAD="/Common/vs_upload_frontend_80"

exists() {
    tmsh -q list "$@" >/dev/null 2>&1
}

virtual_is_internal() {
    local virtual_name="$1"
    tmsh -q list ltm virtual "$virtual_name" one-line 2>/dev/null | grep -q " internal "
}

announce() {
    printf '\n# %s\n' "$*"
}


find_node_by_address() {
    local node_ip="$1"
    tmsh -q list ltm node one-line 2>/dev/null \
        | awk -v ip="$node_ip" '$0 ~ " address " ip " " { print $3; exit }'
}

ensure_node() {
    local result_var="$1"
    local desired_node="$2"
    local node_ip="$3"
    local existing_node=""
    local desired_address=""

    if exists ltm node "$desired_node"; then
        desired_address="$(tmsh -q list ltm node "$desired_node" one-line 2>/dev/null \
            | sed -n 's/.* address \([^ ]*\).*/\1/p' \
            | head -1)"
        if [ -n "$desired_address" ] && [ "$desired_address" != "$node_ip" ]; then
            echo "ERROR: node $desired_node already exists with address $desired_address, expected $node_ip." >&2
            echo "       Use another NODE_* name or remove/recreate the existing node intentionally." >&2
            exit 1
        fi
        tmsh modify ltm node "$desired_node" session user-enabled state user-up
        printf -v "$result_var" '%s' "$desired_node"
        return 0
    fi

    existing_node="$(find_node_by_address "$node_ip")"
    if [ -n "$existing_node" ]; then
        echo "Reusing existing node ${existing_node} for address ${node_ip}."
        tmsh modify ltm node "$existing_node" session user-enabled state user-up
        printf -v "$result_var" '%s' "$existing_node"
        return 0
    fi

    tmsh create ltm node "$desired_node" address "$node_ip" session user-enabled state user-up
    printf -v "$result_var" '%s' "$desired_node"
}

# -----------------------------------------------------------------------------
# Data groups: routing and policy inputs
# -----------------------------------------------------------------------------
announce "Data groups"

if exists ltm data-group internal "$DG_HOST_POOL_MAP"; then
    tmsh modify ltm data-group internal "$DG_HOST_POOL_MAP" type string records replace-all-with { \
        "$HOST_DEV" { data "$POOL_APP_DEV" } \
        "$HOST_TEST" { data "$POOL_APP_TEST" } \
        "$HOST_UAT" { data "$POOL_APP_UAT" } \
        "$HOST_PREPROD" { data "$POOL_APP_PREPROD" } \
    }
else
    tmsh create ltm data-group internal "$DG_HOST_POOL_MAP" type string records add { \
        "$HOST_DEV" { data "$POOL_APP_DEV" } \
        "$HOST_TEST" { data "$POOL_APP_TEST" } \
        "$HOST_UAT" { data "$POOL_APP_UAT" } \
        "$HOST_PREPROD" { data "$POOL_APP_PREPROD" } \
    }
fi

if exists ltm data-group internal "$DG_URI_PREFIXES"; then
    tmsh modify ltm data-group internal "$DG_URI_PREFIXES" type string records replace-all-with { \
        /upload { } \
        /api/documents { } \
    }
else
    tmsh create ltm data-group internal "$DG_URI_PREFIXES" type string records add { \
        /upload { } \
        /api/documents { } \
    }
fi

if exists ltm data-group internal "$DG_REQ_MIMES"; then
    tmsh modify ltm data-group internal "$DG_REQ_MIMES" type string records replace-all-with { \
        multipart/form-data { } \
    }
else
    tmsh create ltm data-group internal "$DG_REQ_MIMES" type string records add { \
        multipart/form-data { } \
    }
fi

if exists ltm data-group internal "$DG_FILE_EXTS"; then
    tmsh modify ltm data-group internal "$DG_FILE_EXTS" type string records replace-all-with { \
        pdf { } \
        doc { } \
        docx { } \
        xls { } \
        xlsx { } \
        jpg { } \
        jpeg { } \
        png { } \
        gif { } \
    }
else
    tmsh create ltm data-group internal "$DG_FILE_EXTS" type string records add { \
        pdf { } \
        doc { } \
        docx { } \
        xls { } \
        xlsx { } \
        jpg { } \
        jpeg { } \
        png { } \
        gif { } \
    }
fi

if exists ltm data-group internal "$DG_FILE_MIMES"; then
    tmsh modify ltm data-group internal "$DG_FILE_MIMES" type string records replace-all-with { \
        application/pdf { } \
        application/msword { } \
        application/vnd.ms-excel { } \
        application/vnd.openxmlformats-officedocument.wordprocessingml.document { } \
        application/vnd.openxmlformats-officedocument.spreadsheetml.sheet { } \
        image/jpeg { } \
        image/png { } \
        image/gif { } \
    }
else
    tmsh create ltm data-group internal "$DG_FILE_MIMES" type string records add { \
        application/pdf { } \
        application/msword { } \
        application/vnd.ms-excel { } \
        application/vnd.openxmlformats-officedocument.wordprocessingml.document { } \
        application/vnd.openxmlformats-officedocument.spreadsheetml.sheet { } \
        image/jpeg { } \
        image/png { } \
        image/gif { } \
    }
fi

# -----------------------------------------------------------------------------
# Monitors
# -----------------------------------------------------------------------------
announce "Monitors"

if exists ltm monitor http "$MON_APP"; then
    tmsh modify ltm monitor http "$MON_APP" \
        adaptive disabled \
        destination "*:${APP_PORT}" \
        interval 30 \
        recv "ok" \
        send "GET /health HTTP/1.1\r\nHost: ${MONITOR_HOST}\r\nConnection: close\r\n\r\n" \
        time-until-up 0 \
        timeout 91
else
    tmsh create ltm monitor http "$MON_APP" \
        adaptive disabled \
        defaults-from /Common/http \
        destination "*:${APP_PORT}" \
        interval 30 \
        recv "ok" \
        send "GET /health HTTP/1.1\r\nHost: ${MONITOR_HOST}\r\nConnection: close\r\n\r\n" \
        time-until-up 0 \
        timeout 91
fi

if exists ltm monitor tcp "$MON_ICAP"; then
    tmsh modify ltm monitor tcp "$MON_ICAP" \
        adaptive disabled \
        destination "*:${ICAP_PORT}" \
        interval 30 \
        recv "ICAP/1.0 200" \
        send "OPTIONS icap://${ICAP_NODE_IP}:${ICAP_PORT}/OMSScanReq-AV ICAP/1.0\r\nHost: ${ICAP_NODE_IP}\r\n\r\n" \
        time-until-up 0 \
        timeout 91
else
    tmsh create ltm monitor tcp "$MON_ICAP" \
        adaptive disabled \
        defaults-from /Common/tcp \
        destination "*:${ICAP_PORT}" \
        interval 30 \
        recv "ICAP/1.0 200" \
        send "OPTIONS icap://${ICAP_NODE_IP}:${ICAP_PORT}/OMSScanReq-AV ICAP/1.0\r\nHost: ${ICAP_NODE_IP}\r\n\r\n" \
        time-until-up 0 \
        timeout 91
fi

# -----------------------------------------------------------------------------
# Nodes
# -----------------------------------------------------------------------------
announce "Nodes"

ensure_node NODE_APP "$NODE_APP" "$APP_NODE_IP"
ensure_node NODE_ICAP "$NODE_ICAP" "$ICAP_NODE_IP"

# -----------------------------------------------------------------------------
# Pools
# -----------------------------------------------------------------------------
announce "Pools"

ensure_app_pool() {
    local pool_name="$1"
    if exists ltm pool "$pool_name"; then
        tmsh modify ltm pool "$pool_name" \
            members replace-all-with { \
                "$NODE_APP:${APP_PORT}" { session user-enabled state user-up } \
            } \
            monitor "$MON_APP"
    else
        tmsh create ltm pool "$pool_name" \
            members add { \
                "$NODE_APP:${APP_PORT}" { session user-enabled state user-up } \
            } \
            monitor "$MON_APP"
    fi
}

ensure_app_pool "$POOL_APP_DEV"
ensure_app_pool "$POOL_APP_TEST"
ensure_app_pool "$POOL_APP_UAT"
ensure_app_pool "$POOL_APP_PREPROD"
ensure_app_pool "$POOL_APP_DEFAULT"

if exists ltm pool "$POOL_ICAP"; then
    tmsh modify ltm pool "$POOL_ICAP" \
        members replace-all-with { \
            "$NODE_ICAP:${ICAP_PORT}" { session user-enabled state user-up } \
        } \
        monitor "$MON_ICAP"
else
    tmsh create ltm pool "$POOL_ICAP" \
        members add { \
            "$NODE_ICAP:${ICAP_PORT}" { session user-enabled state user-up } \
        } \
        monitor "$MON_ICAP"
fi

# -----------------------------------------------------------------------------
# Profiles
# -----------------------------------------------------------------------------
announce "Profiles"

if exists ltm profile tcp "$PROF_TCP_UPLOAD"; then
    tmsh modify ltm profile tcp "$PROF_TCP_UPLOAD" \
        idle-timeout 60 \
        reset-on-timeout enabled
else
    tmsh create ltm profile tcp "$PROF_TCP_UPLOAD" \
        defaults-from /Common/f5-tcp-lan \
        idle-timeout 60 \
        reset-on-timeout enabled
fi

if exists ltm profile tcp "$PROF_TCP_ICAP"; then
    tmsh modify ltm profile tcp "$PROF_TCP_ICAP" \
        idle-timeout 60 \
        reset-on-timeout enabled
else
    tmsh create ltm profile tcp "$PROF_TCP_ICAP" \
        defaults-from /Common/f5-tcp-lan \
        idle-timeout 60 \
        reset-on-timeout enabled
fi

if exists ltm profile http "$PROF_HTTP"; then
    tmsh modify ltm profile http "$PROF_HTTP" \
        insert-xforwarded-for disabled \
        proxy-type reverse \
        request-chunking sustain \
        response-chunking sustain \
        server-agent-name none \
        via-request preserve \
        via-response preserve
else
    tmsh create ltm profile http "$PROF_HTTP" \
        defaults-from /Common/http \
        insert-xforwarded-for disabled \
        proxy-type reverse \
        request-chunking sustain \
        response-chunking sustain \
        server-agent-name none \
        via-request preserve \
        via-response preserve
fi

if exists ltm profile icap "$PROF_ICAP"; then
    tmsh modify ltm profile icap "$PROF_ICAP" \
        preview-length 0 \
        uri "$ICAP_PROFILE_URI"
else
    tmsh create ltm profile icap "$PROF_ICAP" \
        defaults-from /Common/icap \
        preview-length 0 \
        uri "$ICAP_PROFILE_URI"
fi


# -----------------------------------------------------------------------------
# iRule: routing + selective ICAP steering for upload requests
# -----------------------------------------------------------------------------
announce "iRule"

IRULE_BODY_TMP="$(mktemp /tmp/irule_upload_icap_reqmod.XXXXXX.tcl)"
trap 'rm -f "$IRULE_BODY_TMP"' EXIT

cat > "$IRULE_BODY_TMP" <<'IRULE_BODY'
when RULE_INIT {
    set static::MIN_SIZE_BYTES 2048
    set static::MAX_SIZE_BYTES 10485760
    set static::SNIFF_BYTES 16384
    set static::DEFAULT_POOL "/Common/pool_upload_app_default_http"
    set static::REJECT_UNKNOWN_HOST 1
    set static::PRESERVE_INBOUND_XFF 0
    set static::PRESERVE_INBOUND_REQUEST_ID 0
    set static::DEBUG 0
    set static::ENABLE_TIMING_HEADERS 0
    set static::LOG_PREFIX "UPLOAD_ICAP"
}

when HTTP_REQUEST {
    ADAPT::enable request false

    unset -nocomplain upload_candidate upload_host upload_path upload_uri upload_len upload_req_ctype upload_req_start_ms upload_before_icap_ms upload_after_icap_ms

    set req_host [string tolower [getfield [HTTP::host] ":" 1]]
    set req_path [HTTP::path]
    set req_uri [HTTP::uri]

    set selected_pool [class lookup $req_host /Common/dg_upload_host_pool_map]
    if { $selected_pool eq "" } {
        if { $static::REJECT_UNKNOWN_HOST } {
            if { $static::DEBUG } {
                log local0.notice "$static::LOG_PREFIX: rejected unknown_host=$req_host client=[IP::client_addr]"
            }
            HTTP::respond 421 content "Host no permitido." "Content-Type" "text/plain; charset=utf-8"
            return
        }
        set selected_pool $static::DEFAULT_POOL
    }
    pool $selected_pool

    if { [HTTP::method] ne "POST" } { return }
    if { ![class match $req_path starts_with /Common/dg_upload_uri_prefixes] } { return }

    if { [HTTP::header exists "Transfer-Encoding"] && [string first "chunked" [string tolower [HTTP::header value "Transfer-Encoding"]]] >= 0 } {
        if { $static::DEBUG } {
            log local0.warning "$static::LOG_PREFIX: rejected chunked host=$req_host path=$req_path client=[IP::client_addr]"
        }
        HTTP::respond 411 content "Upload sin Content-Length no soportado." "Content-Type" "text/plain; charset=utf-8"
        return
    }

    if { ![HTTP::header exists "Content-Length"] } {
        HTTP::respond 411 content "Se requiere Content-Length valido." "Content-Type" "text/plain; charset=utf-8"
        return
    }

    set clen [HTTP::header value "Content-Length"]
    if { ![string is integer -strict $clen] || $clen <= 0 } {
        HTTP::respond 411 content "Se requiere Content-Length valido." "Content-Type" "text/plain; charset=utf-8"
        return
    }

    if { $clen < $static::MIN_SIZE_BYTES } {
        if { $static::DEBUG } {
            log local0.warning "$static::LOG_PREFIX: rejected undersize len=$clen host=$req_host path=$req_path client=[IP::client_addr]"
        }
        HTTP::respond 400 content "Fichero demasiado pequeno. Minimo 2 KB." "Content-Type" "text/plain; charset=utf-8"
        return
    }

    if { $clen > $static::MAX_SIZE_BYTES } {
        if { $static::DEBUG } {
            log local0.warning "$static::LOG_PREFIX: rejected oversize len=$clen host=$req_host path=$req_path client=[IP::client_addr]"
        }
        HTTP::respond 413 content "Fichero demasiado grande. Maximo 10 MB." "Content-Type" "text/plain; charset=utf-8"
        return
    }

    if { ![HTTP::header exists "Content-Type"] } {
        HTTP::respond 415 content "Se requiere Content-Type multipart/form-data." "Content-Type" "text/plain; charset=utf-8"
        return
    }

    set req_ctype [string tolower [string trim [getfield [HTTP::header value "Content-Type"] ";" 1]]]
    if { ![class match $req_ctype equals /Common/dg_upload_allowed_request_mimes] } {
        if { $static::DEBUG } {
            log local0.warning "$static::LOG_PREFIX: rejected req_ctype=$req_ctype host=$req_host path=$req_path len=$clen client=[IP::client_addr]"
        }
        HTTP::respond 415 content "Tipo de contenido no permitido. Se requiere multipart/form-data." "Content-Type" "text/plain; charset=utf-8"
        return
    }

    HTTP::header replace "X-Client-IP" [IP::client_addr]

    if { $static::PRESERVE_INBOUND_XFF && [HTTP::header exists "X-Forwarded-For"] } {
        HTTP::header replace "X-Forwarded-For" "[HTTP::header value X-Forwarded-For], [IP::client_addr]"
    } else {
        HTTP::header replace "X-Forwarded-For" [IP::client_addr]
    }

    if { $static::PRESERVE_INBOUND_REQUEST_ID && [HTTP::header exists "X-Request-ID"] } {
        set reqid [HTTP::header value "X-Request-ID"]
    } else {
        set reqid "[clock clicks -milliseconds]-[TMM::cmp_unit]-[TCP::client_port]-[expr {int(rand()*1000000)}]"
        HTTP::header replace "X-Request-ID" $reqid
    }

    if { $static::ENABLE_TIMING_HEADERS } {
        set upload_req_start_ms [clock clicks -milliseconds]
        HTTP::header replace "X-F5-Request-Start-Ms" $upload_req_start_ms
    }

    set upload_candidate 1
    set upload_host $req_host
    set upload_path $req_path
    set upload_uri $req_uri
    set upload_len $clen
    set upload_req_ctype $req_ctype

    ADAPT::enable request true

    set collect_size [expr {$clen < $static::SNIFF_BYTES ? $clen : $static::SNIFF_BYTES}]
    HTTP::collect $collect_size

    if { $static::DEBUG } {
        log local0.info "$static::LOG_PREFIX: candidate reqid=$reqid host=$upload_host path=$upload_path len=$upload_len collect=${collect_size}B client=[IP::client_addr] pool=$selected_pool"
    }
}

when HTTP_REQUEST_DATA {
    if { ![info exists upload_candidate] } {
        HTTP::release
        return
    }

    set payload [HTTP::payload]
    set upload_name ""
    set file_ext ""
    set part_ctype ""

    if { ![regexp -nocase {filename="([^"]+)"} $payload -> upload_name] } {
        if { ![regexp -nocase {filename='([^']+)'} $payload -> upload_name] } {
            regexp -nocase {filename=([^\s;\r\n]+)} $payload -> upload_name
        }
    }

    if { $upload_name ne "" && [regexp {\.([^.\/]+)$} [string tolower $upload_name] -> file_ext] } {
        set file_ext [string tolower $file_ext]
    }

    if { [regexp -nocase {content-type:\s*([^\r\n;]+)} $payload -> part_ctype] } {
        set part_ctype [string tolower [string trim $part_ctype]]
    }

    set ext_allowed [expr {$file_ext ne "" && [class match $file_ext equals /Common/dg_upload_allowed_file_exts]}]
    set ctype_allowed [expr {$part_ctype ne "" && [class match $part_ctype equals /Common/dg_upload_allowed_file_mimes]}]

    if { !($ext_allowed || $ctype_allowed) } {
        if { $static::DEBUG } {
            log local0.warning "$static::LOG_PREFIX: rejected filetype ext=$file_ext part_ctype=$part_ctype host=$upload_host path=$upload_path len=$upload_len client=[IP::client_addr]"
        }
        HTTP::respond 415 content "Tipo de fichero no permitido. Permitidos: pdf, xls, xlsx, doc, docx, jpg, jpeg, png, gif." "Content-Type" "text/plain; charset=utf-8"
        return
    }

    if { $static::DEBUG && $ext_allowed && $part_ctype ne "" && !$ctype_allowed } {
        log local0.notice "$static::LOG_PREFIX: suspicious mismatch ext=$file_ext part_ctype=$part_ctype host=$upload_host path=$upload_path client=[IP::client_addr]"
    }

    if { $static::ENABLE_TIMING_HEADERS } {
        set upload_before_icap_ms [clock clicks -milliseconds]
        HTTP::header replace "X-F5-Before-ICAP-Ms" $upload_before_icap_ms
    }

    if { $static::DEBUG } {
        log local0.info "$static::LOG_PREFIX: allowed ext=$file_ext part_ctype=$part_ctype host=$upload_host path=$upload_path len=$upload_len client=[IP::client_addr]"
    }

    HTTP::release
}

when ADAPT_REQUEST_HEADERS {
    if { [HTTP::header exists "Transfer-Encoding"] } {
        HTTP::header remove "Transfer-Encoding"
    }
}

when ADAPT_REQUEST_RESULT {
    if { $static::ENABLE_TIMING_HEADERS } {
        set upload_after_icap_ms [clock clicks -milliseconds]
        HTTP::header replace "X-F5-After-ICAP-Ms" $upload_after_icap_ms
        HTTP::header replace "X-F5-ICAP-Result" [ADAPT::result]
    }

    if { $static::DEBUG } {
        set reqid ""
        if { [HTTP::header exists "X-Request-ID"] } {
            set reqid [HTTP::header value "X-Request-ID"]
        }
        if { [info exists upload_host] } {
            log local0.info "$static::LOG_PREFIX: result=[ADAPT::result] reqid=$reqid host=$upload_host path=$upload_path len=$upload_len client=[IP::client_addr]"
        } else {
            log local0.info "$static::LOG_PREFIX: result=[ADAPT::result] reqid=$reqid client=[IP::client_addr]"
        }
    }
}
IRULE_BODY

# BIG-IP tmsh does not reliably accept multi-line iRule Tcl bodies as
# positional arguments from bash. Keep all LTM objects as tmsh create/modify
# commands, but load this one iRule object through a temporary merge fragment
# using native bigip.conf syntax. This is intentionally scoped to the iRule
# only; the script does not load a full BIG-IP configuration.
IRULE_LOCAL_NAME="$RULE_UPLOAD"
if [[ "$RULE_UPLOAD" == /Common/* ]]; then
    IRULE_LOCAL_NAME="${RULE_UPLOAD#/Common/}"
fi

IRULE_MERGE_TMP="$(mktemp /tmp/irule_upload_icap_reqmod.XXXXXX.tmsh)"
trap 'rm -f "$IRULE_BODY_TMP" "$IRULE_MERGE_TMP"' EXIT

{
    printf 'ltm rule %s {\n' "$IRULE_LOCAL_NAME"
    cat "$IRULE_BODY_TMP"
    printf '\n}\n'
} > "$IRULE_MERGE_TMP"

tmsh load sys config merge file "$IRULE_MERGE_TMP"

rm -f "$IRULE_BODY_TMP" "$IRULE_MERGE_TMP"
trap - EXIT

# -----------------------------------------------------------------------------
# Virtual server used by request-adapt as the internal ICAP service endpoint
# -----------------------------------------------------------------------------
announce "Internal ICAP virtual server"

if exists ltm virtual "$VS_ICAP"; then
    if ! virtual_is_internal "$VS_ICAP"; then
        if [ "$RECREATE_NON_INTERNAL_VS_ICAP" = "1" ]; then
            echo "Existing $VS_ICAP is not internal. Recreating because RECREATE_NON_INTERNAL_VS_ICAP=1."
            tmsh delete ltm virtual "$VS_ICAP"
            tmsh create ltm virtual "$VS_ICAP" \
                destination 0.0.0.0:any \
                internal \
                ip-protocol tcp \
                mask any \
                pool "$POOL_ICAP" \
                profiles { \
                    "$PROF_TCP_ICAP" { } \
                    "$PROF_ICAP" { } \
                } \
                source 0.0.0.0/0 \
                translate-address disabled \
                translate-port disabled
        else
            echo "ERROR: $VS_ICAP exists but is not an internal virtual server." >&2
            echo "       Inspect it with: tmsh list ltm virtual $VS_ICAP" >&2
            echo "       If it is a stale partial object, rerun with RECREATE_NON_INTERNAL_VS_ICAP=1." >&2
            exit 1
        fi
    else
        tmsh modify ltm virtual "$VS_ICAP" \
            destination 0.0.0.0:any \
            ip-protocol tcp \
            mask any \
            pool "$POOL_ICAP" \
            profiles replace-all-with { \
                "$PROF_TCP_ICAP" { } \
                "$PROF_ICAP" { } \
            } \
            source 0.0.0.0/0 \
            translate-address disabled \
            translate-port disabled
    fi
else
    tmsh create ltm virtual "$VS_ICAP" \
        destination 0.0.0.0:any \
        internal \
        ip-protocol tcp \
        mask any \
        pool "$POOL_ICAP" \
        profiles { \
            "$PROF_TCP_ICAP" { } \
            "$PROF_ICAP" { } \
        } \
        source 0.0.0.0/0 \
        translate-address disabled \
        translate-port disabled
fi

# -----------------------------------------------------------------------------
# Request-adapt profile: must be created after the internal ICAP virtual exists.
# -----------------------------------------------------------------------------
announce "Request-adapt profile"

# Hard gate: never create/modify request-adapt unless the internal VS exists and
# BIG-IP reports it as an internal virtual server. This avoids the common tmsh
# failure: "internal-virtual ... does not have 'internal' type".
if ! exists ltm virtual "$VS_ICAP"; then
    echo "ERROR: required internal ICAP virtual $VS_ICAP was not created." >&2
    echo "       Debug with: tmsh list ltm virtual $VS_ICAP" >&2
    exit 1
fi

if ! virtual_is_internal "$VS_ICAP"; then
    echo "ERROR: $VS_ICAP exists but BIG-IP does not report it as internal." >&2
    tmsh list ltm virtual "$VS_ICAP" || true
    echo "       Delete/recreate this object, or rerun with RECREATE_NON_INTERNAL_VS_ICAP=1 if safe." >&2
    exit 1
fi

if exists ltm profile request-adapt "$PROF_REQADAPT"; then
    tmsh modify ltm profile request-adapt "$PROF_REQADAPT" \
        internal-virtual "$VS_ICAP" \
        preview-size 0 \
        service-down-action reset \
        timeout 15000
else
    tmsh create ltm profile request-adapt "$PROF_REQADAPT" \
        defaults-from /Common/requestadapt \
        internal-virtual "$VS_ICAP" \
        preview-size 0 \
        service-down-action reset \
        timeout 15000
fi

# -----------------------------------------------------------------------------
# Public/upload-facing virtual server
# -----------------------------------------------------------------------------
announce "Upload virtual server"

# BIG-IP tmsh command syntax differs from bigip.conf syntax here:
# - create/modify ltm virtual expects collection operators for profiles/rules.
# - To keep this idempotent and avoid create-time parser differences, create or
#   update the virtual with scalar properties first, then replace profiles/rules
#   in dedicated modify commands.
if exists ltm virtual "$VS_UPLOAD"; then
    tmsh modify ltm virtual "$VS_UPLOAD" \
        destination "${VIP_IP}:${VIP_PORT}" \
        ip-protocol tcp \
        mask 255.255.255.255 \
        pool "$POOL_APP_DEFAULT" \
        source 0.0.0.0/0 \
        source-address-translation { type automap } \
        translate-address enabled \
        translate-port enabled
else
    tmsh create ltm virtual "$VS_UPLOAD" \
        destination "${VIP_IP}:${VIP_PORT}" \
        ip-protocol tcp \
        mask 255.255.255.255 \
        pool "$POOL_APP_DEFAULT" \
        source 0.0.0.0/0 \
        source-address-translation { type automap } \
        translate-address enabled \
        translate-port enabled
fi

tmsh modify ltm virtual "$VS_UPLOAD" \
    profiles replace-all-with { \
        "$PROF_TCP_UPLOAD" { } \
        "$PROF_HTTP" { } \
        "$PROF_REQADAPT" { context clientside } \
    }

tmsh modify ltm virtual "$VS_UPLOAD" \
    rules { \
        "$RULE_UPLOAD" \
    }

# -----------------------------------------------------------------------------
# Persist configuration
# -----------------------------------------------------------------------------
announce "Saving BIG-IP configuration"
tmsh save sys config

cat <<SUMMARY

Done.
Created or updated LTM objects:
  ${DG_HOST_POOL_MAP}
  ${DG_URI_PREFIXES}
  ${DG_REQ_MIMES}
  ${DG_FILE_EXTS}
  ${DG_FILE_MIMES}
  ${MON_APP}
  ${MON_ICAP}
  app node: ${NODE_APP}
  icap node: ${NODE_ICAP}
  ${POOL_APP_DEFAULT}
  ${POOL_ICAP}
  ${PROF_ICAP}
  ${PROF_REQADAPT}
  ${RULE_UPLOAD}
  ${VS_ICAP}
  ${VS_UPLOAD}

Next validation commands:
  tmsh list ltm virtual ${VS_UPLOAD}
  tmsh list ltm virtual ${VS_ICAP}
  tmsh show ltm pool ${POOL_ICAP}
  tmsh show ltm pool ${POOL_APP_DEFAULT}
SUMMARY
