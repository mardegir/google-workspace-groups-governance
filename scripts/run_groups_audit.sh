#!/bin/bash
set -euo pipefail

GAM="$HOME/bin/gam7/gam"
if command -v gam >/dev/null 2>&1; then
    GAM="$(command -v gam)"
fi

OUT_DIR="${1:-./raw_export}"
BASELINE="${2:-./policy/expected_memberships.local.csv}"
mkdir -p "$OUT_DIR"

echo "[1/3] Экспорт списка групп..."
"$GAM" print groups fields email,name,description,directMembersCount > "$OUT_DIR/groups.csv"

echo "[2/3] Экспорт участников и ролей (включая вложенные группы)..."
"$GAM" print group-members > "$OUT_DIR/group_members.csv"

echo "[3/3] Экспорт настроек безопасности групп (Groups Settings API)..."
if ! "$GAM" print groups settings > "$OUT_DIR/group_settings.csv"; then
    echo "[WARN] Не удалось выгрузить settings (проверь scope Groups Settings API в GAM7). Аудит продолжится без настроек."
    : > "$OUT_DIR/group_settings.csv"
fi

echo "[DONE] Выгрузка сохранена в $OUT_DIR. Запуск анализатора..."
python3 "$(dirname "$0")/audit_groups.py" "$OUT_DIR" "$BASELINE"
