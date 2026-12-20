/**
 * Paymos Merchant API v1 wire types and Zustand store/slice types for `zustand-paymos`.
 *
 * 100% browser-safe and Node.js-safe (zero Node built-ins, zero runtime dependencies).
 */

import type {
  PaymosCryptoAsset,
  PaymosCurrency,
  PaymosDepositNetwork,
  PaymosInvoiceStatus,
  PaymosPaymentChannelNetwork,
  PaymosRefundMode,
  PaymosWebhookEventType,
  PaymosWithdrawalNetwork,
  PaymosWithdrawalStatus,
} from "./catalog.js";
import type { PaymosStoreError } from "./problemDetails.js";

export type PaymosKeyScope = "payment" | "payout";
export type PaymosKeyEnvironment = "live" | "test";

/** Line item shape matching Paymos `contract.json` (`products_wire`). */
export interface PaymosInvoiceProductItem {
  readonly title: string;
  readonly description?: string | undefined;
  readonly quantity: number;
  readonly unit_amount: string;
}

/** Normalized public order details returned on a Paymos invoice. */
export interface PaymosInvoiceOrderInfo {
  readonly external_id?: string | undefined;
  readonly amount?: string | undefined;
  readonly currency?: PaymosCurrency | undefined;
  readonly network?: PaymosDepositNetwork | undefined;
  readonly client_id?: string | undefined;
  readonly price_id?: string | undefined;
  readonly products?: readonly PaymosInvoiceProductItem[] | undefined;
}

/** Normalized on-chain transfer entry inside `payment.transfers`. */
export interface PaymosInvoiceTransferInfo {
  readonly tx_hash: string;
  readonly amount: string;
  readonly status: string;
  readonly created_at?: number | undefined;
  readonly confirmed_at?: number | null | undefined;
  readonly required_confirmations?: number | undefined;
  readonly estimated_confirmation_at?: number | null | undefined;
  readonly explorer_url?: string | null | undefined;
}

/**
 * Normalized public on-chain payment details returned on a Paymos invoice.
 * Supports positive EVM & Tron (`728126428`) `chain_id` integers and signed negative
 * non-EVM `chain_id` identifiers (`-239` TON, `-2` SOL, `-15` NEAR, `-21` SUI).
 */
export interface PaymosInvoicePaymentInfo {
  readonly network?: string | undefined;
  readonly currency?: PaymosCryptoAsset | undefined;
  readonly chain_id?: number | string | null | undefined;
  readonly address?: string | undefined;
  readonly contract_address?: string | undefined;
  readonly expected?: string | undefined;
  readonly paid?: string | undefined;
  readonly remaining?: string | undefined;
  readonly fee?: string | undefined;
  readonly net?: string | undefined;
  readonly exchange_rate?: string | undefined;
  readonly received?: string | undefined;
  readonly tx_hash?: string | undefined;
  readonly transfers?: readonly PaymosInvoiceTransferInfo[] | undefined;
}

/**
 * Sanitized Paymos invoice state stored in Zustand (keyed by `<live|test>:<invoice_id>`).
 * Enforces zero secrets, validated `payment_url` / `hosted_checkout_url`, string-only
 * monetary fields, and strict crypto-vs-fiat domain separation.
 */
export interface PaymosInvoiceState {
  readonly invoice_id: string;
  readonly status: PaymosInvoiceStatus;
  readonly is_final: boolean;
  readonly is_test: boolean;
  readonly hosted_checkout_url?: string | undefined;
  readonly payment_url?: string | undefined;
  readonly paid_late_at?: number | undefined;
  readonly project_id?: string | undefined;
  readonly external_order_id?: string | undefined;
  readonly amount?: string | undefined;
  readonly currency?: PaymosCurrency | undefined;
  readonly order?: PaymosInvoiceOrderInfo | undefined;
  readonly payment?: PaymosInvoicePaymentInfo | undefined;
  readonly created_at?: number | undefined;
  readonly updated_at?: number | undefined;
  readonly expires_at?: number | undefined;
  readonly completed_at?: number | undefined;
  readonly last_occurred_at?: number | undefined;
  readonly last_event_id?: string | undefined;
}

/** Input payload for `POST /v1/invoices`. */
export interface CreatePaymosInvoiceInput {
  readonly project_id?: string | undefined;
  readonly amount: string;
  readonly currency: PaymosCurrency;
  readonly external_order_id: string;
  readonly network?: PaymosDepositNetwork | undefined;
  readonly customer_fee_percent?: number | undefined;
  readonly client_id?: string | undefined;
  readonly products?: readonly PaymosInvoiceProductItem[] | null | undefined;
}

/** Closed query filters for `GET /v1/invoices` (`client_id` is NOT supported on list). */
export interface ListPaymosInvoicesQuery {
  readonly project_id?: string | undefined;
  readonly status?: PaymosInvoiceStatus | readonly PaymosInvoiceStatus[] | undefined;
  readonly external_order_id?: string | undefined;
  readonly created_from?: number | undefined;
  readonly created_to?: number | undefined;
  readonly cursor?: string | undefined;
  readonly limit?: number | undefined;
}

export interface ListPaymosInvoicesResult {
  readonly items: readonly PaymosInvoiceState[];
  readonly next_cursor?: string | null | undefined;
}

/** Input payload for `POST /v1/invoices/{id}/confirm-payment`. */
export interface ConfirmPaymosInvoicePaymentInput {
  readonly currency: PaymosCryptoAsset;
  readonly network: PaymosDepositNetwork;
}

export type PaymosSandboxInvoiceStage = "paid" | "overpaid" | "underpay" | "cancel";

export interface SimulatePaymosInvoicePaymentInput {
  readonly stage: PaymosSandboxInvoiceStage;
}

export type PaymosSandboxPaymentChannelDepositStage = "confirming" | "reorged" | "confirmed";

export interface SimulatePaymosPaymentChannelDepositInput {
  readonly amount: string;
  readonly currency: PaymosCryptoAsset;
  readonly network: PaymosPaymentChannelNetwork;
  readonly stage?: PaymosSandboxPaymentChannelDepositStage | undefined;
}

/** Input payload for `POST /v1/withdrawals` (`rk_*` Payout key ONLY; strictly 5 fields, no `project_id`). */
export interface CreatePaymosWithdrawalInput {
  readonly destination_address: string;
  readonly network: PaymosWithdrawalNetwork;
  readonly currency: PaymosCryptoAsset;
  readonly amount: string;
  readonly external_order_id: string;
}

/** Normalized Paymos withdrawal wire record returned by `/v1/withdrawals`. */
export interface PaymosWithdrawalRecord {
  readonly withdrawal_id: string;
  readonly external_order_id: string;
  readonly status: PaymosWithdrawalStatus;
  readonly is_final: boolean;
  readonly is_test: boolean;
  readonly amount: string;
  readonly fee?: string | undefined;
  readonly currency: PaymosCryptoAsset;
  readonly network: PaymosWithdrawalNetwork;
  readonly destination_address: string;
  readonly tx_hash?: string | undefined;
  readonly explorer_url?: string | null | undefined;
  readonly created_at: number;
  readonly completed_at?: number | undefined;
  readonly failed_at?: number | undefined;
  readonly cancelled_at?: number | undefined;
}

/** Closed query filters for `GET /v1/withdrawals` (`rk_*` Payout key ONLY; no `currency`/`network`). */
export interface ListPaymosWithdrawalsQuery {
  readonly limit?: number | undefined;
  readonly cursor?: string | undefined;
  readonly status?: PaymosWithdrawalStatus | readonly PaymosWithdrawalStatus[] | undefined;
  readonly external_order_id?: string | undefined;
  readonly created_from?: number | undefined;
  readonly created_to?: number | undefined;
}

export interface ListPaymosWithdrawalsResult {
  readonly items: readonly PaymosWithdrawalRecord[];
  readonly next_cursor: string | null;
}

/** Closed query filters for `GET /v1/refunds` (RFC 3339 timestamps for `created_from`/`created_to`). */
export interface ListPaymosRefundsQuery {
  readonly limit?: number | undefined;
  readonly cursor?: string | undefined;
  readonly invoice_id?: string | undefined;
  readonly status?: PaymosWithdrawalStatus | readonly PaymosWithdrawalStatus[] | undefined;
  readonly created_from?: string | undefined;
  readonly created_to?: string | undefined;
}

export type PaymosPaymentChannelStatus = "active" | "blocked" | "provisioning";

/** Closed query filters for `GET /v1/payment-channels`. */
export interface ListPaymosPaymentChannelsQuery {
  readonly limit?: number | undefined;
  readonly cursor?: string | undefined;
  readonly status?: PaymosPaymentChannelStatus | readonly PaymosPaymentChannelStatus[] | undefined;
  readonly external_id?: string | undefined;
  readonly project_id?: string | undefined;
}

/** Input payload for `POST /v1/refunds` (server-calculated; amount/address/network forbidden). */
export interface CreatePaymosRefundInput {
  readonly invoice_id: string;
  readonly mode: PaymosRefundMode;
  readonly external_order_id: string;
}

export interface PaymosRefundRecord {
  readonly withdrawal_id: string;
  readonly invoice_id: string;
  readonly mode: PaymosRefundMode;
  readonly amount: string;
  readonly currency: PaymosCryptoAsset;
  readonly network: PaymosPaymentChannelNetwork;
  readonly status: PaymosWithdrawalStatus;
  readonly first_sender: string;
  readonly created_at: number;
  readonly type: "refund";
  readonly project_id: string;
  readonly is_test: boolean;
  readonly external_order_id?: string | undefined;
  readonly is_final?: boolean | undefined;
  readonly completed_at?: number | undefined;
  readonly destination_address?: string | undefined;
  readonly tx_hash?: string | undefined;
  readonly explorer_url?: string | null | undefined;
}

export interface ListPaymosRefundsResult {
  readonly items: readonly PaymosRefundRecord[];
  readonly next_cursor: string | null;
}

/** Input payload for `POST /v1/payment-channels` (strictly `{ project_id, external_id }`). */
export interface CreatePaymosPaymentChannelInput {
  readonly project_id?: string | undefined;
  readonly external_id: string;
}

export interface PaymosPaymentChannelTokenInfo {
  readonly symbol: PaymosCryptoAsset;
  readonly minimum_deposit: string | null;
}

export interface PaymosPaymentChannelNetworkInfo {
  readonly network: PaymosPaymentChannelNetwork;
  readonly status: string;
  readonly address: string | null;
  readonly tokens: readonly PaymosPaymentChannelTokenInfo[];
}

export interface PaymosPaymentChannelRecord {
  readonly id: string;
  readonly project_id: string;
  readonly external_id: string;
  readonly status: string;
  readonly is_accepting_payments: boolean;
  readonly is_fully_provisioned: boolean;
  readonly is_test: boolean;
  readonly applied_fee_percent: number;
  readonly customer_fee_percent: number;
  readonly networks: readonly PaymosPaymentChannelNetworkInfo[];
  readonly created_at: number;
  readonly updated_at: number;
}

export interface ListPaymosPaymentChannelsResult {
  readonly items: readonly PaymosPaymentChannelRecord[];
  readonly next_cursor: string | null;
}

export type PaymosPaymentChannelDepositStatus = "confirming" | "reorged" | "confirmed";

export interface PaymosPaymentChannelDepositRecord {
  readonly id: string;
  readonly payment_channel_id?: string | undefined;
  readonly project_id?: string | undefined;
  readonly payment_channel_external_id?: string | undefined;
  readonly status: PaymosPaymentChannelDepositStatus;
  readonly is_final?: boolean | undefined;
  readonly is_test: boolean;
  readonly currency: PaymosCryptoAsset;
  readonly network: PaymosPaymentChannelNetwork;
  readonly chain_id?: number | undefined;
  readonly contract_address?: string | undefined;
  readonly gross: string;
  readonly fee?: string | undefined;
  readonly net?: string | undefined;
  readonly tx_hash?: string | undefined;
  readonly transfer_id?: string | undefined;
  readonly source_address?: string | undefined;
  readonly destination_address?: string | undefined;
  readonly block_height?: number | undefined;
  readonly explorer_url?: string | null | undefined;
  readonly created_at?: number | undefined;
  readonly updated_at?: number | undefined;
  readonly confirmed_at?: number | undefined;
}

export interface PaymosPaymentChannelDepositFeedBlockage {
  readonly deposit_id: string;
  readonly reason: string;
}

export interface ListPaymosPaymentChannelDepositsQuery {
  readonly limit?: number | undefined;
  readonly cursor?: string | undefined;
  readonly project_id?: string | undefined;
  readonly payment_channel_id?: string | undefined;
  readonly confirmed_from?: number | undefined;
}

export interface ListPaymosPaymentChannelDepositsResult {
  readonly items: readonly PaymosPaymentChannelDepositRecord[];
  readonly next_cursor: string;
  readonly confirmed_from?: number | undefined;
  readonly blocked?: PaymosPaymentChannelDepositFeedBlockage | undefined;
  readonly nextQuery: (overrideLimit?: number) => ListPaymosPaymentChannelDepositsQuery;
}

export interface PaymosAssetBalance {
  readonly currency: PaymosCryptoAsset;
  readonly available: string;
  readonly pending?: string | undefined;
  readonly locked?: string | undefined;
  readonly total?: string | undefined;
}

export interface PaymosSystemTimeResult {
  readonly server_time: number;
  readonly raw: Readonly<Record<string, unknown>>;
}

export interface PaymosReconcileWebhookEnvelope {
  readonly event_id: string;
  readonly event_type: PaymosWebhookEventType;
  readonly version?: number | undefined;
  readonly occurred_at: number;
  readonly data: Readonly<Record<string, unknown>>;
}

export type PaymosReconcileReason =
  | "created"
  | "updated"
  | "reorg_rewound"
  | "paid_late_recorded"
  | "stale_event_ignored"
  | "duplicate_event"
  | "monotonic_status_preserved"
  | "unchanged";

export interface PaymosReconcileInvoiceResult {
  readonly applied: boolean;
  readonly created: boolean;
  readonly reorgRewound: boolean;
  readonly key: string;
  readonly reason: PaymosReconcileReason;
  readonly invoice: PaymosInvoiceState;
}

export type PaymosPendingOperation = "create" | "refresh" | "cancel" | null;

export interface PaymosInvoiceSliceState {
  /** Paymos invoices strictly partitioned by `<live|test>:<invoice_id>`. */
  readonly invoices: Readonly<Record<string, PaymosInvoiceState>>;
  /** Partition key (`<live|test>:<invoice_id>`) of the active checkout invoice, or `null`. */
  readonly activeInvoiceKey: string | null;
  readonly loading: boolean;
  readonly pendingOperation: PaymosPendingOperation;
  readonly error: PaymosStoreError | null;
  readonly lastSyncedAt: number | null;
}

export interface PaymosInvoiceSliceActions {
  createInvoice: (input: CreatePaymosInvoiceInput) => Promise<PaymosInvoiceState>;
  refreshInvoice: (invoiceId: string) => Promise<PaymosInvoiceState>;
  cancelInvoice: (invoiceId: string, reason: string) => Promise<PaymosInvoiceState>;
  applyWebhookSnapshot: (event: PaymosReconcileWebhookEnvelope) => PaymosReconcileInvoiceResult;
  selectInvoice: (invoiceKeyOrId: string | null, isTest?: boolean) => void;
  clearError: () => void;
  reset: () => void;
}

export type PaymosInvoiceSlice = PaymosInvoiceSliceState & PaymosInvoiceSliceActions;
