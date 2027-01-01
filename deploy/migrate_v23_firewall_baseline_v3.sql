-- Migration: v23 Firewall baseline v3. Idempotent.
-- Adds dpi_profiles_json column to firewall_baseline for storing
-- DPI profile references in versioned firewall baselines.

ALTER TABLE firewall_baseline ADD COLUMN dpi_profiles_json JSON NULL DEFAULT NULL;
ALTER TABLE firewall_baseline ADD COLUMN baseline_version INT NOT NULL DEFAULT 2;
UPDATE firewall_baseline SET baseline_version = 3 WHERE dpi_profiles_json IS NOT NULL;