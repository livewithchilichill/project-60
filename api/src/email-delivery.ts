// EMAIL_VERIFICATION_FREEZE §1: the single email egress port. Every outbound
// message rides the Cloudflare Email Service send_email binding (EMAIL) through
// this module — no other module touches env.EMAIL. Sender is the user-rulled
// noreply@livewith.cc (no hyphen). Missing binding / sender-domain problems are
// honest not-ready states, never fabricated delivery success.
import type { EmailErrorCode } from '@lwcc/contracts/identity-email-v2';

export const EMAIL_SENDER_ADDRESS = 'noreply@livewith.cc';
export const EMAIL_SENDER_NAME = 'Live with ChiliChill';

// Minimal structural shape of the workerd send_email binding (wrangler types
// are not generated in this repo; the production binding and the Miniflare
// local mock both satisfy this surface).
export interface SendEmailBinding {
  send(message: { to: string; from: string; subject: string; html?: string; text?: string }): Promise<{ messageId: string }>;
}

export interface EmailMessage {
  to: string;
  subject: string;
  html: string;
  text: string;
}

export type EmailSendOutcome =
  | { ok: true; messageId: string }
  | { ok: false; code: Extract<EmailErrorCode, 'email_delivery_not_ready' | 'email_send_failed'> | 'quota_exceeded' };

export interface EmailDeliveryPort {
  readonly ready: boolean;
  send(message: EmailMessage): Promise<EmailSendOutcome>;
}

const NOT_READY_CODES = new Set([
  'E_SENDER_DOMAIN_NOT_AVAILABLE', 'E_EMAIL_SENDING_NOT_READY', 'E_SENDER_NOT_VERIFIED', 'E_SENDER_DOMAIN_NOT_CONFIGURED',
]);
const QUOTA_CODES = new Set(['E_RATE_LIMIT_EXCEEDED', 'E_DAILY_LIMIT_EXCEEDED']);

export function createSendEmailDelivery(binding: SendEmailBinding | undefined, sender: string = EMAIL_SENDER_ADDRESS): EmailDeliveryPort {
  if (!binding || typeof binding.send !== 'function') {
    return { ready: false, send: async () => ({ ok: false, code: 'email_delivery_not_ready' }) };
  }
  return {
    ready: true,
    async send(message) {
      try {
        const result = await binding.send({
          to: message.to,
          from: `${EMAIL_SENDER_NAME} <${sender}>`,
          subject: message.subject,
          html: message.html,
          text: message.text,
        });
        if (!result || typeof result.messageId !== 'string') return { ok: false, code: 'email_send_failed' };
        return { ok: true, messageId: result.messageId };
      } catch (error) {
        const code = (error as { code?: unknown })?.code;
        if (typeof code === 'string' && NOT_READY_CODES.has(code)) return { ok: false, code: 'email_delivery_not_ready' };
        if (typeof code === 'string' && QUOTA_CODES.has(code)) return { ok: false, code: 'quota_exceeded' };
        return { ok: false, code: 'email_send_failed' };
      }
    },
  };
}

// A not-ready port keeps the honest 503 face everywhere (freeze §1.3).
export const NOT_READY_EMAIL_DELIVERY: EmailDeliveryPort = Object.freeze({
  ready: false,
  send: async () => ({ ok: false as const, code: 'email_delivery_not_ready' as const }),
});

// ---- templates (zh-CN, dual text/html, no external resources) ------------------------------

export function maskEmailAddress(email: string): string {
  const [local, domain] = email.split('@');
  if (!domain) return email;
  const head = local.slice(0, 1);
  return `${head}***@${domain}`;
}

function shell(title: string, bodyHtml: string, bodyText: string): { html: string; text: string } {
  return {
    html: `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${title}</title></head>`
      + `<body style="margin:0;padding:24px;background:#f6f7f9;font-family:system-ui,-apple-system,'Segoe UI',sans-serif;color:#1c2430;">`
      + `<div style="max-width:480px;margin:0 auto;background:#ffffff;border-radius:16px;padding:32px;">${bodyHtml}`
      + `<p style="margin:28px 0 0;font-size:12px;color:#8a94a3;">Live with ChiliChill · noreply@livewith.cc</p></div></body></html>`,
    text: `${bodyText}\n\nLive with ChiliChill · noreply@livewith.cc`,
  };
}

export type VerificationPurpose = 'register' | 'bind' | 'change' | 'step-up' | 'old-confirm';

const PURPOSE_LABEL: Record<VerificationPurpose, string> = {
  register: '注册账号',
  bind: '绑定邮箱',
  change: '更换邮箱',
  'step-up': '确认敏感操作',
  'old-confirm': '确认更换邮箱',
};

export function verificationCodeEmail(options: { purpose: VerificationPurpose; code: string; minutes: number }): EmailMessage {
  const label = PURPOSE_LABEL[options.purpose];
  const subject = `【Live with ChiliChill】${label}验证码`;
  const { html, text } = shell(subject,
    `<h1 style="margin:0 0 16px;font-size:20px;">${label}验证码</h1>`
    + `<p style="margin:0 0 12px;font-size:14px;line-height:1.7;">你正在进行「${label}」。验证码：</p>`
    + `<p style="margin:0 0 12px;font-size:32px;font-weight:700;letter-spacing:6px;">${options.code}</p>`
    + `<p style="margin:0;font-size:13px;color:#5c6675;line-height:1.7;">${options.minutes} 分钟内有效。如果不是你本人操作，请忽略这封邮件。</p>`,
    `你正在进行「${label}」。验证码：${options.code}（${options.minutes} 分钟内有效）。如果不是你本人操作，请忽略这封邮件。`);
  return { to: '', subject, html, text };
}

export function emailChangedNotificationEmail(options: { newEmail: string; at: string }): EmailMessage {
  const subject = '【Live with ChiliChill】你的邮箱已被更换';
  const masked = maskEmailAddress(options.newEmail);
  // 安全对齐（换绑后旧重置链接失效）：旧地址不再具备找回通道，文案不再指向
  // 已失效的「找回密码」，改为明确说明收信迁移＋联系管理员。
  const { html, text } = shell(subject,
    `<h1 style="margin:0 0 16px;font-size:20px;">邮箱更换通知</h1>`
    + `<p style="margin:0 0 12px;font-size:14px;line-height:1.7;">你的账号邮箱已于 ${options.at} 更换为 ${masked}。</p>`
    + `<p style="margin:0 0 12px;font-size:14px;line-height:1.7;">此地址将不再接收本账号的验证码与找回密码邮件，相关邮件将发送至新邮箱。</p>`
    + `<p style="margin:0;font-size:13px;color:#5c6675;line-height:1.7;">如果不是你本人操作，请立即联系站点管理员。</p>`,
    `你的账号邮箱已于 ${options.at} 更换为 ${masked}。此地址将不再接收本账号的验证码与找回密码邮件，相关邮件将发送至新邮箱。如果不是你本人操作，请立即联系站点管理员。`);
  return { to: '', subject, html, text };
}

export function passwordResetEmail(options: { url: string }): EmailMessage {
  const subject = '【Live with ChiliChill】找回密码';
  const { html, text } = shell(subject,
    `<h1 style="margin:0 0 16px;font-size:20px;">找回密码</h1>`
    + `<p style="margin:0 0 12px;font-size:14px;line-height:1.7;">点击下面的链接设置新密码（链接限时有效）：</p>`
    + `<p style="margin:0 0 12px;font-size:14px;line-height:1.7;word-break:break-all;"><a href="${options.url}" style="color:#2f6fed;">${options.url}</a></p>`
    + `<p style="margin:0;font-size:13px;color:#5c6675;line-height:1.7;">如果不是你本人操作，请忽略这封邮件。</p>`,
    `找回密码：${options.url}（链接限时有效）。如果不是你本人操作，请忽略这封邮件。`);
  return { to: '', subject, html, text };
}