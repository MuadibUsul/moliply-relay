# MOLIPLY.COM AI 网关灾难恢复与备份运维手册 (Disaster Recovery Runbook)

本文档说明 `moliply.com` (`moliply-relay`) 网关数据库的在线一致性热备、异地对象存储（Cloudflare R2 / AWS S3）自动归档以及故障恢复验证流程。

---

## 一、环境变量配置（`.env`）

在网关容器 `.env` 中配置以下参数即可开启异地 S3 / Cloudflare R2 自动上传（未配置时默认仅保存在本地 `/data/backups` 并按期滚动清理）：

```env
# 异地对象存储备份（兼容 Cloudflare R2 / AWS S3 / Backblaze B2 / MinIO）
BACKUP_S3_ENDPOINT=https://<account_id>.r2.cloudflarestorage.com
BACKUP_S3_BUCKET=moliply-backups
BACKUP_S3_ACCESS_KEY=<your_r2_access_key>
BACKUP_S3_SECRET_KEY=<your_r2_secret_key>
BACKUP_S3_REGION=auto
BACKUP_RETENTION_DAYS=14
```

---

## 二、执行在线无锁热备与定时任务配置

### 1. 手动立即备份（零停机、不锁表）
- **SQLite WAL 模式**：脚本内部调用标准库 `sqlite3.Connection.backup()` 在线热拷贝接口，即使存在高频 SSE 流式计费写入，也能生成 100% 事务一致的快照并自动执行 `PRAGMA integrity_check` 自检。
- **PostgreSQL 模式**：自动切换调用 `pg_dump --format=custom --no-owner` 导出一致性归档。

```bash
docker exec moliply-relay-relay-1 python scripts/backup_to_s3.py --out-dir /data/backups
```

### 2. 宿主机 Cron 定时策略（每日全备 + 每 4 小时增量热备 + 每日财务对账）
在宿主机 `/etc/cron.d/moliply-relay-ops` 添加：

```cron
# 每 4 小时执行一次在线快照与 R2/S3 异地上传
0 */4 * * * root docker exec moliply-relay-relay-1 python scripts/backup_to_s3.py --out-dir /data/backups >> /var/log/moliply-backup.log 2>&1

# 每日 UTC 00:05 执行自动财务对账（发现账实偏差或渠道倒挂暗亏自动推送飞书/企微/TG 告警）
5 0 * * * root docker exec moliply-relay-relay-1 python scripts/reconcile_daily.py --hours 24 >> /var/log/moliply-reconcile.log 2>&1
```

---

## 三、备份完整性校验与灾难恢复步骤

### 1. 恢复前演练自检（沙箱临时目录校验 SHA-256 与表完整性）
```bash
docker exec moliply-relay-relay-1 python scripts/backup_to_s3.py \
  --verify-restore /data/backups/moliply_relay_20261202T000000Z.sqlite3.gz
```
看到 `Restore verification passed: {'verified': True, 'integrity_check': 'ok', ...}` 即表示归档文件完好无损。

### 2. 生产故障恢复步骤（SQLite 场景）
1. **停止网关写入容器**：
   ```bash
   cd /home/deploy/moliply-relay && docker compose stop relay
   ```
2. **备份当前受损现场文件并解压恢复**：
   ```bash
   VOL="/var/lib/docker/volumes/moliply-relay_moliply_relay_data/_data"
   mv "$VOL/moliply_relay.sqlite3" "$VOL/moliply_relay.sqlite3.corrupt.$(date +%s)" || true
   rm -f "$VOL/moliply_relay.sqlite3-wal" "$VOL/moliply_relay.sqlite3-shm"
   gunzip -c "$VOL/backups/moliply_relay_<TIMESTAMP>.sqlite3.gz" > "$VOL/moliply_relay.sqlite3"
   ```
3. **拉起服务并验证迁移与状态接口**：
   ```bash
   docker compose start relay
   curl -fsSL https://moliply.com/v1/status | head -c 400
   ```

### 3. 生产故障恢复步骤（PostgreSQL 场景）
```bash
gunzip -c moliply_relay_<TIMESTAMP>.pgdump.gz > /tmp/restore.pgdump
pg_restore --clean --if-exists --no-owner --dbname "$DATABASE_URL" /tmp/restore.pgdump
rm -f /tmp/restore.pgdump
```

### 4. 数据库 Schema 迁移回滚（如需回退版本）
```bash
# 回滚全部新增迁移至基线版本
docker exec moliply-relay-relay-1 python -m app.migrations downgrade base

# 重新升级至最新版本并初始化默认分组
docker exec moliply-relay-relay-1 python -m app.migrations upgrade
```
