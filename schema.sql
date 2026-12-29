SET FOREIGN_KEY_CHECKS=0;
CREATE TABLE IF NOT EXISTS `approval_requests` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `user_id` bigint NOT NULL,
  `card_id` bigint NOT NULL,
  `amount` bigint NOT NULL,
  `description` varchar(200) NOT NULL,
  `status` enum('PENDING','APPROVED','REJECTED') NOT NULL DEFAULT 'PENDING',
  `reviewed_by` bigint DEFAULT NULL,
  `review_note` varchar(500) NOT NULL DEFAULT '',
  `requested_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `reviewed_at` timestamp NULL DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `fk_approval_user` (`user_id`),
  KEY `fk_approval_card` (`card_id`),
  KEY `fk_approval_reviewer` (`reviewed_by`),
  KEY `idx_approval_status` (`status`,`requested_at`),
  CONSTRAINT `fk_approval_card` FOREIGN KEY (`card_id`) REFERENCES `cards` (`id`) ON DELETE CASCADE,
  CONSTRAINT `fk_approval_reviewer` FOREIGN KEY (`reviewed_by`) REFERENCES `users` (`id`) ON DELETE SET NULL,
  CONSTRAINT `fk_approval_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
CREATE TABLE IF NOT EXISTS `audit_logs` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `actor_user_id` bigint DEFAULT NULL,
  `action` varchar(80) NOT NULL,
  `entity_type` varchar(40) NOT NULL,
  `entity_id` bigint NOT NULL DEFAULT '0',
  `details` json DEFAULT NULL,
  `ip_address` varchar(64) NOT NULL DEFAULT '',
  `created_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  KEY `idx_audit_created` (`created_at`),
  KEY `idx_audit_actor` (`actor_user_id`),
  CONSTRAINT `fk_audit_actor` FOREIGN KEY (`actor_user_id`) REFERENCES `users` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
CREATE TABLE IF NOT EXISTS `card_limits` (
  `card_id` bigint NOT NULL,
  `limit_amount` bigint NOT NULL,
  `period` enum('DAILY','MONTHLY') NOT NULL DEFAULT 'DAILY',
  `created_by` bigint DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`card_id`),
  KEY `fk_card_limits_user` (`created_by`),
  CONSTRAINT `fk_card_limits_card` FOREIGN KEY (`card_id`) REFERENCES `cards` (`id`) ON DELETE CASCADE,
  CONSTRAINT `fk_card_limits_user` FOREIGN KEY (`created_by`) REFERENCES `users` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
CREATE TABLE IF NOT EXISTS `cards` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `label` varchar(100) NOT NULL DEFAULT 'SYSTEM CARD',
  `card_no` varchar(32) NOT NULL,
  `status` enum('ACTIVE','PASSIVE') NOT NULL DEFAULT 'PASSIVE',
  `user_id` bigint NOT NULL,
  `created_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `unique_user_card` (`user_id`,`card_no`),
  CONSTRAINT `fk_cards_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
CREATE TABLE IF NOT EXISTS `login_sessions` (
  `session_id` char(64) NOT NULL,
  `user_id` bigint NOT NULL,
  `user_agent` varchar(255) NOT NULL DEFAULT '',
  `ip_address` varchar(64) NOT NULL DEFAULT '',
  `created_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `last_seen_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `expires_at` timestamp NOT NULL,
  `revoked_at` timestamp NULL DEFAULT NULL,
  PRIMARY KEY (`session_id`),
  KEY `idx_login_sessions_user` (`user_id`,`revoked_at`,`last_seen_at`),
  CONSTRAINT `fk_login_session_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
CREATE TABLE IF NOT EXISTS `merchant_profiles` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `user_id` bigint NOT NULL,
  `business_name` varchar(100) NOT NULL,
  `merchant_code` varchar(24) NOT NULL,
  `created_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `user_id` (`user_id`),
  UNIQUE KEY `merchant_code` (`merchant_code`),
  CONSTRAINT `fk_merchant_profile_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
CREATE TABLE IF NOT EXISTS `notifications` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `user_id` bigint NOT NULL,
  `kind` varchar(40) NOT NULL,
  `title` varchar(120) NOT NULL,
  `message` varchar(255) NOT NULL,
  `reference` varchar(40) NOT NULL DEFAULT '',
  `read_at` timestamp NULL DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  KEY `idx_notifications_user_created` (`user_id`,`created_at`),
  KEY `idx_notifications_user_read` (`user_id`,`read_at`),
  CONSTRAINT `fk_notification_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
CREATE TABLE IF NOT EXISTS `risk_alerts` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `user_id` bigint NOT NULL,
  `card_id` bigint NOT NULL,
  `approval_id` bigint DEFAULT NULL,
  `alert_type` varchar(60) NOT NULL,
  `severity` enum('LOW','MEDIUM','HIGH') NOT NULL DEFAULT 'MEDIUM',
  `message` varchar(500) NOT NULL,
  `status` enum('OPEN','REVIEWED','DISMISSED') NOT NULL DEFAULT 'OPEN',
  `created_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  KEY `fk_risk_user` (`user_id`),
  KEY `fk_risk_card` (`card_id`),
  KEY `fk_risk_approval` (`approval_id`),
  KEY `idx_risk_status` (`status`,`created_at`),
  CONSTRAINT `fk_risk_approval` FOREIGN KEY (`approval_id`) REFERENCES `approval_requests` (`id`) ON DELETE SET NULL,
  CONSTRAINT `fk_risk_card` FOREIGN KEY (`card_id`) REFERENCES `cards` (`id`) ON DELETE CASCADE,
  CONSTRAINT `fk_risk_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
CREATE TABLE IF NOT EXISTS `security_events` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `email` varchar(190) NOT NULL DEFAULT '',
  `ip_address` varchar(64) NOT NULL DEFAULT '',
  `event_type` varchar(40) NOT NULL,
  `created_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  KEY `idx_security_event_type` (`event_type`,`created_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
CREATE TABLE IF NOT EXISTS `transaction_idempotency` (
  `user_id` bigint NOT NULL,
  `idempotency_key` varchar(128) NOT NULL,
  `transaction_id` bigint DEFAULT NULL,
  `approval_id` bigint DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`user_id`,`idempotency_key`),
  KEY `fk_idempotency_transaction` (`transaction_id`),
  KEY `fk_idempotency_approval` (`approval_id`),
  CONSTRAINT `fk_idempotency_approval` FOREIGN KEY (`approval_id`) REFERENCES `approval_requests` (`id`) ON DELETE CASCADE,
  CONSTRAINT `fk_idempotency_transaction` FOREIGN KEY (`transaction_id`) REFERENCES `transactions` (`id`) ON DELETE CASCADE,
  CONSTRAINT `fk_idempotency_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
CREATE TABLE IF NOT EXISTS `transactions` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `card_id` bigint NOT NULL,
  `amount` bigint NOT NULL,
  `description` varchar(200) NOT NULL,
  `created_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  KEY `fk_transactions_card` (`card_id`),
  KEY `idx_transactions_created` (`created_at`),
  CONSTRAINT `fk_transactions_card` FOREIGN KEY (`card_id`) REFERENCES `cards` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
CREATE TABLE IF NOT EXISTS `users` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `email` varchar(190) NOT NULL,
  `password_hash` varchar(255) NOT NULL,
  `created_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  `role` varchar(20) NOT NULL DEFAULT 'USER',
  `token_version` bigint NOT NULL DEFAULT '0',
  `mfa_enabled` tinyint(1) NOT NULL DEFAULT '0',
  `mfa_secret_enc` varbinary(512) DEFAULT NULL,
  `mfa_last_used_step` bigint NOT NULL DEFAULT '0',
  PRIMARY KEY (`id`),
  UNIQUE KEY `email` (`email`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
CREATE TABLE IF NOT EXISTS `wallet_accounts` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `user_id` bigint NOT NULL,
  `currency` char(3) NOT NULL DEFAULT 'KES',
  `created_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `is_frozen` tinyint(1) NOT NULL DEFAULT '0',
  PRIMARY KEY (`id`),
  UNIQUE KEY `user_id` (`user_id`),
  CONSTRAINT `fk_wallet_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
CREATE TABLE IF NOT EXISTS `wallet_disputes` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `transfer_id` bigint NOT NULL,
  `user_id` bigint NOT NULL,
  `reason` varchar(40) NOT NULL,
  `details` varchar(1000) NOT NULL DEFAULT '',
  `status` enum('OPEN','REVIEWING','RESOLVED','REJECTED') NOT NULL DEFAULT 'OPEN',
  `admin_note` varchar(1000) NOT NULL DEFAULT '',
  `reviewed_by` bigint DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  KEY `idx_wallet_disputes_status` (`status`,`created_at`),
  KEY `idx_wallet_disputes_user` (`user_id`,`created_at`),
  KEY `fk_wallet_dispute_transfer` (`transfer_id`),
  KEY `fk_wallet_dispute_reviewer` (`reviewed_by`),
  CONSTRAINT `fk_wallet_dispute_reviewer` FOREIGN KEY (`reviewed_by`) REFERENCES `users` (`id`) ON DELETE SET NULL,
  CONSTRAINT `fk_wallet_dispute_transfer` FOREIGN KEY (`transfer_id`) REFERENCES `wallet_transfers` (`id`) ON DELETE RESTRICT,
  CONSTRAINT `fk_wallet_dispute_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
CREATE TABLE IF NOT EXISTS `wallet_entries` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `transfer_id` bigint NOT NULL,
  `account_id` bigint NOT NULL,
  `amount_signed` bigint NOT NULL,
  `created_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `unique_wallet_posting` (`transfer_id`,`account_id`),
  KEY `idx_wallet_entries_account` (`account_id`,`created_at`),
  CONSTRAINT `fk_wallet_entry_account` FOREIGN KEY (`account_id`) REFERENCES `wallet_accounts` (`id`) ON DELETE RESTRICT,
  CONSTRAINT `fk_wallet_entry_transfer` FOREIGN KEY (`transfer_id`) REFERENCES `wallet_transfers` (`id`) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
CREATE TABLE IF NOT EXISTS `wallet_limits` (
  `user_id` bigint NOT NULL,
  `per_transfer_limit` bigint NOT NULL DEFAULT '70000',
  `daily_limit` bigint NOT NULL DEFAULT '150000',
  `weekly_limit` bigint NOT NULL DEFAULT '500000',
  `updated_by` bigint DEFAULT NULL,
  `updated_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`user_id`),
  KEY `fk_wallet_limits_admin` (`updated_by`),
  CONSTRAINT `fk_wallet_limits_admin` FOREIGN KEY (`updated_by`) REFERENCES `users` (`id`) ON DELETE SET NULL,
  CONSTRAINT `fk_wallet_limits_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE,
  CONSTRAINT `chk_wallet_limit_daily` CHECK ((`daily_limit` > 0)),
  CONSTRAINT `chk_wallet_limit_transfer` CHECK ((`per_transfer_limit` > 0)),
  CONSTRAINT `chk_wallet_limit_weekly` CHECK ((`weekly_limit` > 0))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
CREATE TABLE IF NOT EXISTS `wallet_profiles` (
  `user_id` bigint NOT NULL,
  `username` varchar(24) DEFAULT NULL,
  `phone_number` varchar(16) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`user_id`),
  UNIQUE KEY `username` (`username`),
  UNIQUE KEY `phone_number` (`phone_number`),
  CONSTRAINT `fk_wallet_profile_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
CREATE TABLE IF NOT EXISTS `wallet_risk_events` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `user_id` bigint NOT NULL,
  `transfer_id` bigint DEFAULT NULL,
  `event_type` varchar(60) NOT NULL,
  `severity` enum('LOW','MEDIUM','HIGH') NOT NULL DEFAULT 'MEDIUM',
  `details` varchar(500) NOT NULL DEFAULT '',
  `created_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  KEY `idx_wallet_risk_created` (`created_at`),
  KEY `idx_wallet_risk_user` (`user_id`,`created_at`),
  KEY `fk_wallet_risk_transfer` (`transfer_id`),
  CONSTRAINT `fk_wallet_risk_transfer` FOREIGN KEY (`transfer_id`) REFERENCES `wallet_transfers` (`id`) ON DELETE SET NULL,
  CONSTRAINT `fk_wallet_risk_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
CREATE TABLE IF NOT EXISTS `wallet_security` (
  `user_id` bigint NOT NULL,
  `pin_hash` varchar(255) NOT NULL,
  `failed_attempts` int NOT NULL DEFAULT '0',
  `locked_until` timestamp NULL DEFAULT NULL,
  `updated_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`user_id`),
  CONSTRAINT `fk_wallet_security_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
CREATE TABLE IF NOT EXISTS `wallet_transfers` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `reference` varchar(40) NOT NULL,
  `sender_account_id` bigint NOT NULL,
  `recipient_account_id` bigint NOT NULL,
  `amount` bigint NOT NULL,
  `currency` char(3) NOT NULL DEFAULT 'KES',
  `memo` varchar(140) NOT NULL DEFAULT '',
  `status` enum('POSTED','REVERSED') NOT NULL DEFAULT 'POSTED',
  `idempotency_key` varchar(100) NOT NULL,
  `request_hash` char(64) NOT NULL,
  `created_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `reversal_of` bigint DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `reference` (`reference`),
  UNIQUE KEY `unique_wallet_request` (`sender_account_id`,`idempotency_key`),
  UNIQUE KEY `unique_wallet_reversal` (`reversal_of`),
  KEY `idx_wallet_sender` (`sender_account_id`,`created_at`),
  KEY `idx_wallet_recipient` (`recipient_account_id`,`created_at`),
  CONSTRAINT `fk_wallet_reversal_original` FOREIGN KEY (`reversal_of`) REFERENCES `wallet_transfers` (`id`) ON DELETE RESTRICT,
  CONSTRAINT `fk_wallet_transfer_recipient` FOREIGN KEY (`recipient_account_id`) REFERENCES `wallet_accounts` (`id`) ON DELETE RESTRICT,
  CONSTRAINT `fk_wallet_transfer_sender` FOREIGN KEY (`sender_account_id`) REFERENCES `wallet_accounts` (`id`) ON DELETE RESTRICT,
  CONSTRAINT `chk_wallet_transfer_amount` CHECK ((`amount` > 0))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
SET FOREIGN_KEY_CHECKS=1;


CREATE TABLE IF NOT EXISTS `mpesa_payments` (
  `id` bigint NOT NULL AUTO_INCREMENT,
  `user_id` bigint NOT NULL,
  `account_reference` varchar(32) NOT NULL,
  `phone_number` varchar(16) NOT NULL,
  `amount` bigint NOT NULL,
  `merchant_request_id` varchar(100) DEFAULT NULL,
  `checkout_request_id` varchar(100) DEFAULT NULL,
  `mpesa_receipt` varchar(32) DEFAULT NULL,
  `wallet_transfer_id` bigint DEFAULT NULL,
  `status` enum('INITIATING','PENDING','SUCCESS','FAILED','REVIEW') NOT NULL DEFAULT 'INITIATING',
  `result_code` bigint DEFAULT NULL,
  `result_description` varchar(500) DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `completed_at` timestamp NULL DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `unique_mpesa_reference` (`account_reference`),
  UNIQUE KEY `unique_mpesa_checkout` (`checkout_request_id`),
  UNIQUE KEY `unique_mpesa_receipt` (`mpesa_receipt`),
  KEY `idx_mpesa_user_created` (`user_id`,`created_at`),
  CONSTRAINT `fk_mpesa_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE RESTRICT,
  CONSTRAINT `fk_mpesa_wallet_transfer` FOREIGN KEY (`wallet_transfer_id`) REFERENCES `wallet_transfers` (`id`) ON DELETE RESTRICT,
  CONSTRAINT `chk_mpesa_amount` CHECK (`amount` > 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS `mpesa_clearing_accounts` (
  `id` tinyint NOT NULL,
  `account_id` bigint NOT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `unique_mpesa_clearing_account` (`account_id`),
  CONSTRAINT `fk_mpesa_clearing_wallet` FOREIGN KEY (`account_id`) REFERENCES `wallet_accounts` (`id`) ON DELETE RESTRICT,
  CONSTRAINT `chk_mpesa_clearing_singleton` CHECK (`id` = 1)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
