#!/bin/bash
# =============================================================================
# post-install-cleanup.sh
# Hardening post-instalación para MetaDefender ICAP Server
#
# Uso: sudo bash post-install-cleanup.sh
# Ejecutar DESPUÉS de que mdicapsrv esté activo y licenciado
# =============================================================================

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

log_ok()   { echo -e "${GREEN}  ✅${NC} $1"; }
log_warn() { echo -e "${YELLOW}  ⚠️${NC}  $1"; }
log_fail() { echo -e "${RED}  ❌${NC} $1"; }
log_info() { echo -e "${BLUE}  ℹ️${NC}  $1"; }
section()  { echo -e "\n${BLUE}══ $1 ══${NC}"; }

# Verificar que se ejecuta como root
if [ "$EUID" -ne 0 ]; then
    log_fail "Ejecutar como root: sudo bash post-install-cleanup.sh"
    exit 1
fi

# =============================================================================
section "1. VERIFICAR SERVICIO ACTIVO"
# =============================================================================

if systemctl is-active mdicapsrv &>/dev/null; then
    log_ok "mdicapsrv activo — procediendo con hardening"
else
    log_fail "mdicapsrv NO está activo — no proceder hasta que el servicio funcione"
    exit 1
fi

# =============================================================================
section "2. ELIMINAR PASSWORD DEL IGNITION FILE"
# =============================================================================

IGNITION="/etc/mdicapsrv/mdicapsrv.ignition"

if [ -f "$IGNITION" ]; then
    if grep -q "^password=" "$IGNITION"; then
        sed -i '/^password=/d' "$IGNITION"
        log_ok "password= eliminada de $IGNITION"
    else
        log_info "password= ya no está en $IGNITION"
    fi

    # Asegurar permisos correctos
    chmod 640 "$IGNITION"
    chown root:root "$IGNITION"
    log_ok "Permisos 640 root:root aplicados a $IGNITION"

    # Verificar contenido final
    log_info "Contenido final del ignition file:"
    cat "$IGNITION"
else
    log_warn "$IGNITION no encontrado"
fi

# =============================================================================
section "3. RESTAURAR SELINUX ENFORCING"
# =============================================================================

CURRENT_MODE=$(getenforce)
CONFIG_MODE=$(grep ^SELINUX= /etc/selinux/config | cut -d= -f2)

log_info "Modo actual SELinux: $CURRENT_MODE"
log_info "Modo en config: $CONFIG_MODE"

if [ "$CURRENT_MODE" = "Permissive" ]; then
    # Verificar que no hay denials pendientes
    DENIALS=$(ausearch -m avc -ts today 2>/dev/null | grep mdicapsrv | wc -l || echo "0")
    log_info "AVC denials de mdicapsrv hoy: $DENIALS"

    if [ "$DENIALS" -gt 0 ]; then
        log_warn "$DENIALS AVC denials encontrados — generando política SELinux"
        ausearch -m avc -ts today 2>/dev/null | grep mdicapsrv | \
            audit2allow -M mdicapsrv_poc 2>/dev/null && \
            semodule -i mdicapsrv_poc.pp 2>/dev/null && \
            log_ok "Política mdicapsrv_poc aplicada" || \
            log_warn "No se pudo generar política automática — revisar manualmente"
    fi

    setenforce 1
    log_ok "SELinux restaurado a Enforcing (runtime)"
else
    log_ok "SELinux ya en $CURRENT_MODE"
fi

if [ "$CONFIG_MODE" != "enforcing" ]; then
    log_warn "Config file tiene SELINUX=$CONFIG_MODE — cambiar a enforcing manualmente si es necesario"
fi

# =============================================================================
section "4. VERIFICAR SERVICIOS EN BOOT"
# =============================================================================

for SVC in mdicapsrv mdicapsrv-pg; do
    if systemctl is-enabled "$SVC" &>/dev/null; then
        log_ok "$SVC habilitado en boot"
    else
        systemctl enable "$SVC"
        log_ok "$SVC habilitado en boot (activado ahora)"
    fi
done

# =============================================================================
section "5. LIMPIAR ARCHIVOS DE INSTALACIÓN"
# =============================================================================

# Eliminar RPM si existe en home
for RPM_FILE in /home/*/mdicapsrv-*.rpm /root/mdicapsrv-*.rpm /tmp/mdicapsrv-*.rpm; do
    if [ -f "$RPM_FILE" ]; then
        rm -f "$RPM_FILE"
        log_ok "RPM eliminado: $RPM_FILE"
    fi
done

# Eliminar log de instalación temporal
if [ -f /tmp/mdicapsrv-install.log ]; then
    rm -f /tmp/mdicapsrv-install.log
    log_ok "Log de instalación temporal eliminado"
fi

# =============================================================================
section "6. VERIFICAR PERMISOS DE DIRECTORIOS CRÍTICOS"
# =============================================================================

declare -A EXPECTED_PERMS=(
    ["/etc/mdicapsrv"]="755"
    ["/var/log/mdicapsrv"]="755"
    ["/var/lib/mdicapsrv/pg_data"]="700"
)

for DIR in "${!EXPECTED_PERMS[@]}"; do
    if [ -d "$DIR" ]; then
        ACTUAL=$(stat -c "%a" "$DIR")
        EXPECTED="${EXPECTED_PERMS[$DIR]}"
        if [ "$ACTUAL" = "$EXPECTED" ]; then
            log_ok "$DIR permisos $ACTUAL"
        else
            log_warn "$DIR permisos $ACTUAL (esperado $EXPECTED)"
        fi
    fi
done

# =============================================================================
section "7. TEST RÁPIDO DE CONECTIVIDAD ICAP"
# =============================================================================

if command -v c-icap-client &>/dev/null; then
    log_info "Verificando puerto ICAP 1344..."
    if timeout 5 bash -c "echo > /dev/tcp/localhost/1344" 2>/dev/null; then
        log_ok "Puerto 1344 accesible localmente"
    else
        log_warn "Puerto 1344 no responde — verificar estado del servicio"
    fi
else
    log_info "c-icap-client no instalado — test de puerto omitido"
fi

# =============================================================================
section "RESUMEN FINAL"
# =============================================================================

echo ""
log_info "Estado final del sistema:"
systemctl status mdicapsrv --no-pager | grep -E "Active:|Main PID:" | sed 's/^/    /'
echo ""
log_info "SELinux: $(getenforce)"
log_info "Puertos escuchando:"
ss -tlnp 2>/dev/null | grep -E "1344|1345|8048|5433" | sed 's/^/    /'
echo ""
log_ok "Post-install cleanup completado"
log_info "Acceso UI: http://$(hostname -I | awk '{print $1}'):8048"
