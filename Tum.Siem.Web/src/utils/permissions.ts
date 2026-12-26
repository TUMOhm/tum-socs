// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import type { ActiveTab } from '../components/layout/Sidebar';
import type { UserProfile } from '../types/auth';

export const PERMISSIONS = {
  RADAR_READ: 'radar:read',
  LOGS_READ: 'logs:read',
  LOGS_INGEST: 'logs:ingest',
  INCIDENTS_READ: 'incidents:read',
  INCIDENTS_WRITE: 'incidents:write',
  INCIDENTS_DELETE: 'incidents:delete',
  RULES_READ: 'rules:read',
  RULES_WRITE: 'rules:write',
  RULES_DELETE: 'rules:delete',
  DECODERS_READ: 'decoders:read',
  POSTURE_READ: 'posture:read',
  POSTURE_SCAN: 'posture:scan',
  AGENTS_READ: 'agents:read',
  AGENTS_MANAGE: 'agents:manage',
  AGENTS_DELETE: 'agents:delete',
  AI_ANALYZE: 'ai:analyze',
  AI_CONFIGURE: 'ai:configure',
  HUNTING_RUN: 'hunting:run',
  OT_READ: 'ot:read',
  OT_MANAGE: 'ot:manage',
  PURPLE_OPERATE: 'purple:operate',
  COMPLIANCE_READ: 'compliance:read',
  COMPLIANCE_WRITE: 'compliance:write',
  AUDIT_READ: 'audit:read',
  AUDIT_EXPORT: 'audit:export',
  INTEGRATIONS_READ: 'integrations:read',
  INTEGRATIONS_OPERATE: 'integrations:operate',
  DEPLOYMENT_READ: 'deployment:read',
  INFRA_OPERATE: 'infra:operate',
  USERS_READ: 'users:read',
  USERS_MANAGE: 'users:manage',
  USERS_DELETE: 'users:delete',
  GROUPS_MANAGE: 'groups:manage',
  ALERTS_READ: 'alerts:read',
  ALERTS_MANAGE: 'alerts:manage',
  ALERTS_DELETE: 'alerts:delete',
  SETTINGS_READ: 'settings:read',
  SETTINGS_MANAGE: 'settings:manage',
  OIDC_MANAGE: 'oidc:manage',
} as const;

export type PermissionCode = (typeof PERMISSIONS)[keyof typeof PERMISSIONS];

export const ALL_PERMISSION_CODES: readonly PermissionCode[] = [
  PERMISSIONS.RADAR_READ,
  PERMISSIONS.LOGS_READ,
  PERMISSIONS.LOGS_INGEST,
  PERMISSIONS.INCIDENTS_READ,
  PERMISSIONS.INCIDENTS_WRITE,
  PERMISSIONS.INCIDENTS_DELETE,
  PERMISSIONS.RULES_READ,
  PERMISSIONS.RULES_WRITE,
  PERMISSIONS.RULES_DELETE,
  PERMISSIONS.DECODERS_READ,
  PERMISSIONS.POSTURE_READ,
  PERMISSIONS.POSTURE_SCAN,
  PERMISSIONS.AGENTS_READ,
  PERMISSIONS.AGENTS_MANAGE,
  PERMISSIONS.AGENTS_DELETE,
  PERMISSIONS.AI_ANALYZE,
  PERMISSIONS.AI_CONFIGURE,
  PERMISSIONS.HUNTING_RUN,
  PERMISSIONS.OT_READ,
  PERMISSIONS.OT_MANAGE,
  PERMISSIONS.PURPLE_OPERATE,
  PERMISSIONS.COMPLIANCE_READ,
  PERMISSIONS.COMPLIANCE_WRITE,
  PERMISSIONS.AUDIT_READ,
  PERMISSIONS.AUDIT_EXPORT,
  PERMISSIONS.INTEGRATIONS_READ,
  PERMISSIONS.INTEGRATIONS_OPERATE,
  PERMISSIONS.DEPLOYMENT_READ,
  PERMISSIONS.INFRA_OPERATE,
  PERMISSIONS.USERS_READ,
  PERMISSIONS.USERS_MANAGE,
  PERMISSIONS.USERS_DELETE,
  PERMISSIONS.GROUPS_MANAGE,
  PERMISSIONS.ALERTS_READ,
  PERMISSIONS.ALERTS_MANAGE,
  PERMISSIONS.ALERTS_DELETE,
  PERMISSIONS.SETTINGS_READ,
  PERMISSIONS.SETTINGS_MANAGE,
  PERMISSIONS.OIDC_MANAGE,
];

export interface PermissionMeta {
  code: PermissionCode;
  moduleKey: string;
  moduleTh: string;
  moduleEn: string;
  nameTh: string;
  nameEn: string;
  descriptionTh: string;
  descriptionEn: string;
}

export const PERMISSION_CATALOG_META: readonly PermissionMeta[] = [
  {
    code: PERMISSIONS.RADAR_READ,
    moduleKey: 'monitoring',
    moduleTh: 'เรดาร์ภัยคุกคาม (Monitoring)',
    moduleEn: 'Threat Radar & Graph',
    nameTh: 'ดูเรดาร์และกราฟการโจมตี',
    nameEn: 'View Radar & Graph',
    descriptionTh: 'ดูหน้าแดชบอร์ด ล่าภัยคุกคาม และกราฟเชื่อมโยงการโจมตี',
    descriptionEn: 'Access live threat radar, threat hunting, and attack graph.',
  },
  {
    code: PERMISSIONS.LOGS_READ,
    moduleKey: 'logs',
    moduleTh: 'สืบค้นพยานหลักฐาน (Log Explorer)',
    moduleEn: 'Forensic Log Explorer',
    nameTh: 'สืบค้นและอ่าน Log',
    nameEn: 'Query Logs & Receipts',
    descriptionTh: 'ค้นหา Log ย้อนหลังและตรวจใบรับรอง SHA-256 WORM',
    descriptionEn: 'Search historical logs and inspect WORM receipts.',
  },
  {
    code: PERMISSIONS.LOGS_INGEST,
    moduleKey: 'logs',
    moduleTh: 'สืบค้นพยานหลักฐาน (Log Explorer)',
    moduleEn: 'Forensic Log Explorer',
    nameTh: 'นำเข้า Log & จำลองโจมตี',
    nameEn: 'Ingest & Simulate',
    descriptionTh: 'นำเข้า Raw Logs โหลดชุดข้อมูล และยิง Red-Team Simulator',
    descriptionEn: 'Batch ingest raw logs, load datasets, and run simulator.',
  },
  {
    code: PERMISSIONS.INCIDENTS_READ,
    moduleKey: 'incidents',
    moduleTh: 'จัดการเคสเหตุการณ์ (Incidents)',
    moduleEn: 'Security Incidents',
    nameTh: 'ดูรายการเคส',
    nameEn: 'View Incidents',
    descriptionTh: 'อ่านรายละเอียดเคสและบันทึกการสืบสวน',
    descriptionEn: 'Inspect security incident cases and timelines.',
  },
  {
    code: PERMISSIONS.INCIDENTS_WRITE,
    moduleKey: 'incidents',
    moduleTh: 'จัดการเคสเหตุการณ์ (Incidents)',
    moduleEn: 'Security Incidents',
    nameTh: 'สร้าง / อัปเดตเคส',
    nameEn: 'Create & Triage',
    descriptionTh: 'เปิดเคสใหม่ อัปเดตสถานะ และเพิ่มบันทึกสืบสวน',
    descriptionEn: 'Create cases, update triage state, and add notes.',
  },
  {
    code: PERMISSIONS.INCIDENTS_DELETE,
    moduleKey: 'incidents',
    moduleTh: 'จัดการเคสเหตุการณ์ (Incidents)',
    moduleEn: 'Security Incidents',
    nameTh: 'ลบเคสถาวร',
    nameEn: 'Delete Incidents',
    descriptionTh: 'ลบรายการเคสเหตุการณ์ออกจากคิวการจัดการ',
    descriptionEn: 'Permanently delete incident records.',
  },
  {
    code: PERMISSIONS.RULES_READ,
    moduleKey: 'rules',
    moduleTh: 'กฎตรวจจับ Sigma & MITRE Matrix',
    moduleEn: 'Detection Rules & MITRE',
    nameTh: 'ดูกฎและทดสอบ Sandbox',
    nameEn: 'View Rules & MITRE',
    descriptionTh: 'ตรวจสอบกฎ Sigma และดูตาราง MITRE ATT&CK',
    descriptionEn: 'Inspect Sigma detection rules and MITRE matrix.',
  },
  {
    code: PERMISSIONS.RULES_WRITE,
    moduleKey: 'rules',
    moduleTh: 'กฎตรวจจับ Sigma & MITRE Matrix',
    moduleEn: 'Detection Rules & MITRE',
    nameTh: 'สร้าง / แก้ไข / เปิด-ปิดกฎ',
    nameEn: 'Create / Edit / Toggle',
    descriptionTh: 'เพิ่มกฎ YAML นำเข้าชุดกฎ และเปิด/ปิดกฎตรวจจับ',
    descriptionEn: 'Author YAML rules, upload rule packs, and toggle state.',
  },
  {
    code: PERMISSIONS.RULES_DELETE,
    moduleKey: 'rules',
    moduleTh: 'กฎตรวจจับ Sigma & MITRE Matrix',
    moduleEn: 'Detection Rules & MITRE',
    nameTh: 'ลบกฎตรวจจับ',
    nameEn: 'Delete Rules',
    descriptionTh: 'ลบกฎตรวจจับ Sigma ออกจากคลังถาวร',
    descriptionEn: 'Permanently delete Sigma detection rules.',
  },
  {
    code: PERMISSIONS.DECODERS_READ,
    moduleKey: 'decoders',
    moduleTh: 'ตัวถอดรหัส Log (Decoders)',
    moduleEn: 'Log Decoders',
    nameTh: 'ดูและทดสอบ Dry-Run Decoder',
    nameEn: 'Inspect & Dry-Run',
    descriptionTh: 'ดู Pipeline Decoder และทดสอบ Parse Raw Log',
    descriptionEn: 'Inspect decoder chains and test raw log parsing.',
  },
  {
    code: PERMISSIONS.POSTURE_READ,
    moduleKey: 'posture',
    moduleTh: 'ความแข็งแกร่งระบบ & CVE (Posture)',
    moduleEn: 'SCA Posture & CVE',
    nameTh: 'ดูผลประเมิน SCA Baseline',
    nameEn: 'View SCA Posture',
    descriptionTh: 'ดูคะแนนความแข็งแกร่งและผลตรวจ Baseline',
    descriptionEn: 'Review host hardening checks and compliance scores.',
  },
  {
    code: PERMISSIONS.POSTURE_SCAN,
    moduleKey: 'posture',
    moduleTh: 'ความแข็งแกร่งระบบ & CVE (Posture)',
    moduleEn: 'SCA Posture & CVE',
    nameTh: 'สั่งสแกนช่องโหว่ CVE',
    nameEn: 'Run Live CVE Scan',
    descriptionTh: 'เทียบแพ็กเกจกับฐานข้อมูลช่องโหว่ OSV.dev แบบสด',
    descriptionEn: 'Correlate installed packages with OSV.dev advisories.',
  },
  {
    code: PERMISSIONS.AGENTS_READ,
    moduleKey: 'agents',
    moduleTh: 'เครื่องปลายทาง & ตรวจไฟล์ (Agents & FIM)',
    moduleEn: 'Endpoint Agents & FIM',
    nameTh: 'ดูรายการ Agents & FIM',
    nameEn: 'View Agents & FIM',
    descriptionTh: 'ดูสถานะ Heartbeat, Inventory, และไฟล์ Baseline',
    descriptionEn: 'Monitor fleet agents, inventory, and FIM snapshots.',
  },
  {
    code: PERMISSIONS.AGENTS_MANAGE,
    moduleKey: 'agents',
    moduleTh: 'เครื่องปลายทาง & ตรวจไฟล์ (Agents & FIM)',
    moduleEn: 'Endpoint Agents & FIM',
    nameTh: 'ลงทะเบียน / จัดกลุ่ม / ตั้งค่า FIM',
    nameEn: 'Enroll / Group / FIM',
    descriptionTh: 'สร้าง Token ลงทะเบียน จัดกลุ่มเครื่อง และตั้งค่า Baseline FIM',
    descriptionEn: 'Enroll agents, manage groups, and set FIM baselines.',
  },
  {
    code: PERMISSIONS.AGENTS_DELETE,
    moduleKey: 'agents',
    moduleTh: 'เครื่องปลายทาง & ตรวจไฟล์ (Agents & FIM)',
    moduleEn: 'Endpoint Agents & FIM',
    nameTh: 'เพิกถอน / ลบ Agent',
    nameEn: 'Revoke / Delete Agent',
    descriptionTh: 'เพิกถอนสิทธิ์ Token และลบเครื่อง Agent ออกจากระบบ',
    descriptionEn: 'Revoke credentials and remove endpoint agents.',
  },
  {
    code: PERMISSIONS.AI_ANALYZE,
    moduleKey: 'ai',
    moduleTh: 'วิเคราะห์ภัยคุกคามด้วย AI',
    moduleEn: 'AI Threat Intelligence',
    nameTh: 'สั่งวิเคราะห์ภัยคุกคามด้วย AI',
    nameEn: 'Run AI Analysis',
    descriptionTh: 'ส่งเหตุการณ์ที่ปิดบัง PII ให้โมเดล AI วิเคราะห์',
    descriptionEn: 'Execute AI-assisted threat triage.',
  },
  {
    code: PERMISSIONS.AI_CONFIGURE,
    moduleKey: 'ai',
    moduleTh: 'วิเคราะห์ภัยคุกคามด้วย AI',
    moduleEn: 'AI Threat Intelligence',
    nameTh: 'ตั้งค่า AI Provider & API Key',
    nameEn: 'Configure Provider',
    descriptionTh: 'ตั้งค่า Ollama / Cloud LLM และทดสอบการเชื่อมต่อ',
    descriptionEn: 'Configure LLM endpoints and API credentials.',
  },
  {
    code: PERMISSIONS.HUNTING_RUN,
    moduleKey: 'hunting',
    moduleTh: 'ล่าภัยคุกคามอัตโนมัติ',
    moduleEn: 'Autonomous Threat Hunting',
    nameTh: 'สั่งล่าและดูผลการล่าภัยคุกคาม',
    nameEn: 'Run & Review Hunts',
    descriptionTh: 'สั่งรันสมมติฐานการล่า (H1/H2) และดูบันทึกการรันย้อนหลัง',
    descriptionEn: 'Run the built-in hunt hypotheses (H1/H2) and review the hunt run audit trail.',
  },
  {
    code: PERMISSIONS.OT_READ,
    moduleKey: 'ot',
    moduleTh: 'สุขอนามัยและการเบี่ยงเบนของระบบ OT',
    moduleEn: 'OT Hygiene & Drift',
    nameTh: 'ดูค่าฐานและการแจ้งเตือน OT',
    nameEn: 'View OT Baselines & Alerts',
    descriptionTh: 'ดูค่าฐานเชิงสถิติแบบกำหนดแน่นอนและการแจ้งเตือน OT',
    descriptionEn: 'View deterministic OT drift baselines and OT hygiene alerts.',
  },
  {
    code: PERMISSIONS.OT_MANAGE,
    moduleKey: 'ot',
    moduleTh: 'สุขอนามัยและการเบี่ยงเบนของระบบ OT',
    moduleEn: 'OT Hygiene & Drift',
    nameTh: 'รีเซ็ตค่าฐานของอุปกรณ์',
    nameEn: 'Reset OT Baselines',
    descriptionTh: 'ล้างค่าฐานของอุปกรณ์หลังซ่อมบำรุงหรือสอบเทียบ เพื่อให้เรียนรู้ใหม่',
    descriptionEn: 'Reset a device baseline after maintenance so it relearns.',
  },
  {
    code: PERMISSIONS.PURPLE_OPERATE,
    moduleKey: 'rules',
    moduleTh: 'กฎตรวจจับ Sigma',
    moduleEn: 'Detection Rules',
    nameTh: 'เปิดใช้กฎจาก AI และ Purple Team',
    nameEn: 'Enable AI & Purple-Synthesized Rules',
    descriptionTh: 'เปิดใช้กฎที่ AI หรือ Purple Team สร้างและถูกพักไว้แบบปิด (ต้องอนุมัติระดับ DoA 2 และบันทึก audit)',
    descriptionEn: 'Enable Sigma rules staged disabled by the AI gate or purple-team synthesis (DoA Level 2; audited).',
  },
  {
    code: PERMISSIONS.COMPLIANCE_READ,
    moduleKey: 'compliance',
    moduleTh: 'กฎหมาย ม.26 · PDPA · มาตรฐานสากล',
    moduleEn: 'Compliance & Multi-Framework',
    nameTh: 'ดูรายงาน ม.26 / PCI / GDPR / NIST',
    nameEn: 'View Compliance',
    descriptionTh: 'ดูผลประเมิน 5 มาตรฐาน ตรวจสอบ WORM และทดสอบ PDPA',
    descriptionEn: 'Inspect compliance scorecards and verify WORM chains.',
  },
  {
    code: PERMISSIONS.COMPLIANCE_WRITE,
    moduleKey: 'compliance',
    moduleTh: 'กฎหมาย ม.26 · PDPA · มาตรฐานสากล',
    moduleEn: 'Compliance & Multi-Framework',
    nameTh: 'แก้ไขนโยบาย PDPA & Retention',
    nameEn: 'Modify Policy',
    descriptionTh: 'เปิด/ปิดกฎ PDPA 7 ประเภท และวันจัดเก็บ WORM',
    descriptionEn: 'Update PII redaction rules and retention policies.',
  },
  {
    code: PERMISSIONS.AUDIT_READ,
    moduleKey: 'audit',
    moduleTh: 'บันทึกการตรวจการใช้งานเว็บ (Web Audit)',
    moduleEn: 'Web Activity Audit Trail',
    nameTh: 'ดูบันทึก Web Audit & OWASP Detail',
    nameEn: 'View Audit Trail',
    descriptionTh: 'สืบค้นกิจกรรมผู้ใช้งาน API การเข้าสู่ระบบ และสายโซ่ Hash',
    descriptionEn: 'Query operator web activity, logins, and access denials.',
  },
  {
    code: PERMISSIONS.AUDIT_EXPORT,
    moduleKey: 'audit',
    moduleTh: 'บันทึกการตรวจการใช้งานเว็บ (Web Audit)',
    moduleEn: 'Web Activity Audit Trail',
    nameTh: 'ส่งออกรายงาน Audit (CSV / JSON)',
    nameEn: 'Export Audit Trail',
    descriptionTh: 'ดาวน์โหลดไฟล์ CSV / JSON เพื่อยื่นตรวจสอบภายนอก',
    descriptionEn: 'Download forensic CSV/JSON exports of audit logs.',
  },
  {
    code: PERMISSIONS.INTEGRATIONS_READ,
    moduleKey: 'integrations',
    moduleTh: 'ตัวเชื่อมต่อ Cloud & Docker Collectors',
    moduleEn: 'Cloud & Docker Collectors',
    nameTh: 'ดูรายการ Connectors',
    nameEn: 'View Connectors',
    descriptionTh: 'ดูสถานะการเชื่อมต่อ Docker, GitHub, M365, AWS, GCP',
    descriptionEn: 'Inspect cloud & container audit collector configurations.',
  },
  {
    code: PERMISSIONS.INTEGRATIONS_OPERATE,
    moduleKey: 'integrations',
    moduleTh: 'ตัวเชื่อมต่อ Cloud & Docker Collectors',
    moduleEn: 'Cloud & Docker Collectors',
    nameTh: 'ตั้งค่า / Test / Sync ลง WORM',
    nameEn: 'Configure, Test & Sync',
    descriptionTh: 'แก้ไข URL/Token ทดสอบการเชื่อมต่อ และ Sync Log จริง',
    descriptionEn: 'Update collector settings, test connectivity, and sync events.',
  },
  {
    code: PERMISSIONS.DEPLOYMENT_READ,
    moduleKey: 'infrastructure',
    moduleTh: 'ติดตั้งและปฏิบัติการโครงสร้างพื้นฐาน',
    moduleEn: 'Deployment & Infrastructure',
    nameTh: 'ดู Blueprint & สถานะ Cluster',
    nameEn: 'View Nodes & Presets',
    descriptionTh: 'สร้างไฟล์ Docker/K8s และดูสถานะเครื่องเซิร์ฟเวอร์',
    descriptionEn: 'Generate deployment manifests and inspect host metrics.',
  },
  {
    code: PERMISSIONS.INFRA_OPERATE,
    moduleKey: 'infrastructure',
    moduleTh: 'ติดตั้งและปฏิบัติการโครงสร้างพื้นฐาน',
    moduleEn: 'Deployment & Infrastructure',
    nameTh: 'สั่งสเกล Surge / Cyber Range',
    nameEn: 'Scale / Cyber Range',
    descriptionTh: 'ควบคุม Surge Governor และสเกลระบบ',
    descriptionEn: 'Operate cluster scaling and the surge governor.',
  },
  {
    code: PERMISSIONS.USERS_READ,
    moduleKey: 'users',
    moduleTh: 'บัญชีผู้ใช้งาน (User Directory)',
    moduleEn: 'User Accounts',
    nameTh: 'ดูรายชื่อผู้ใช้และสิทธิ์',
    nameEn: 'View Users',
    descriptionTh: 'ดูบัญชีผู้ใช้ สถานะ และสิทธิ์รวมที่ได้รับ',
    descriptionEn: 'View operator accounts and permission grants.',
  },
  {
    code: PERMISSIONS.USERS_MANAGE,
    moduleKey: 'users',
    moduleTh: 'บัญชีผู้ใช้งาน (User Directory)',
    moduleEn: 'User Accounts',
    nameTh: 'สร้าง / แก้ไขผู้ใช้ / รีเซ็ตรหัส',
    nameEn: 'Create & Edit Users',
    descriptionTh: 'สร้างบัญชีใหม่ แก้ไขบทบาท เปิด/ระงับ และเปลี่ยนรหัสผ่าน',
    descriptionEn: 'Create users, update roles/profiles, and reset passwords.',
  },
  {
    code: PERMISSIONS.USERS_DELETE,
    moduleKey: 'users',
    moduleTh: 'บัญชีผู้ใช้งาน (User Directory)',
    moduleEn: 'User Accounts',
    nameTh: 'ลบบัญชีผู้ใช้',
    nameEn: 'Delete Users',
    descriptionTh: 'ลบบัญชีผู้ปฏิบัติงานออกจากระบบถาวร',
    descriptionEn: 'Permanently delete SIEM operator accounts.',
  },
  {
    code: PERMISSIONS.GROUPS_MANAGE,
    moduleKey: 'groups',
    moduleTh: 'กลุ่มสิทธิ์และสมาชิก (Permission Groups)',
    moduleEn: 'Permission Groups',
    nameTh: 'สร้าง / แก้ไข / ลบกลุ่ม และเพิ่ม-ลดสมาชิก',
    nameEn: 'Manage Groups & Members',
    descriptionTh: 'สร้างกลุ่มสิทธิ์ เพิ่ม/ลดสิทธิ์ของกลุ่ม จัดการสมาชิก และลบกลุ่ม',
    descriptionEn: 'Create, update, assign members/permissions, and delete groups.',
  },
  {
    code: PERMISSIONS.ALERTS_READ,
    moduleKey: 'alerts',
    moduleTh: 'ช่องทางแจ้งเตือนภายนอก (Webhooks)',
    moduleEn: 'Outbound Alert Channels',
    nameTh: 'ดูช่องทางแจ้งเตือน',
    nameEn: 'View Alert Channels',
    descriptionTh: 'ดูรายการ Discord / Slack / Webhook ที่ตั้งค่าไว้',
    descriptionEn: 'View configured outbound alert notification channels.',
  },
  {
    code: PERMISSIONS.ALERTS_MANAGE,
    moduleKey: 'alerts',
    moduleTh: 'ช่องทางแจ้งเตือนภายนอก (Webhooks)',
    moduleEn: 'Outbound Alert Channels',
    nameTh: 'สร้าง / แก้ไข / ทดสอบส่ง',
    nameEn: 'Create, Edit & Test',
    descriptionTh: 'เพิ่ม แก้ไข เปิด/ปิด และทดสอบยิง Webhook แจ้งเตือน',
    descriptionEn: 'Create, update, toggle, and test alert webhooks.',
  },
  {
    code: PERMISSIONS.ALERTS_DELETE,
    moduleKey: 'alerts',
    moduleTh: 'ช่องทางแจ้งเตือนภายนอก (Webhooks)',
    moduleEn: 'Outbound Alert Channels',
    nameTh: 'ลบช่องทางแจ้งเตือน',
    nameEn: 'Delete Channels',
    descriptionTh: 'ลบช่องทางแจ้งเตือนออกจากระบบถาวร',
    descriptionEn: 'Delete outbound notification channels.',
  },
  {
    code: PERMISSIONS.SETTINGS_READ,
    moduleKey: 'settings',
    moduleTh: 'ตั้งค่าระบบและเอนจิน (System Config)',
    moduleEn: 'System Configuration',
    nameTh: 'ดูการตั้งค่าระบบ',
    nameEn: 'View System Config',
    descriptionTh: 'ตรวจสอบพารามิเตอร์รันไทม์ โหมดป้องกัน และ NTP/Retention',
    descriptionEn: 'Inspect runtime SIEM settings and defense posture.',
  },
  {
    code: PERMISSIONS.SETTINGS_MANAGE,
    moduleKey: 'settings',
    moduleTh: 'ตั้งค่าระบบและเอนจิน (System Config)',
    moduleEn: 'System Configuration',
    nameTh: 'แก้ไขการตั้งค่าระบบ',
    nameEn: 'Modify System Config',
    descriptionTh: 'แก้ไข Defense Mode, Threshold, Retention และ CORS',
    descriptionEn: 'Update engine settings, defense mode, and CORS origins.',
  },
  {
    code: PERMISSIONS.OIDC_MANAGE,
    moduleKey: 'oidc',
    moduleTh: 'พิสูจน์ตัวตนองค์กร (OAuth 2.0 / OIDC SSO)',
    moduleEn: 'Enterprise OIDC SSO',
    nameTh: 'ตั้งค่า & ทดสอบ External IdP (SSO)',
    nameEn: 'Configure & Test SSO',
    descriptionTh: 'กำหนด Google / Microsoft Entra / GitHub / Keycloak SSO',
    descriptionEn: 'Configure external OIDC/OAuth2 providers and test discovery.',
  },
];

export interface PermissionMatrixRow {
  resourceKey: string;
  titleTh: string;
  titleEn: string;
  read?: PermissionCode;
  write?: PermissionCode;
  del?: PermissionCode;
  operate?: PermissionCode;
}

export const PERMISSION_MATRIX_ROWS: readonly PermissionMatrixRow[] = [
  {
    resourceKey: 'monitoring',
    titleTh: 'เรดาร์ & ล่าภัยคุกคาม (Monitoring)',
    titleEn: 'Threat Radar & Hunting',
    read: PERMISSIONS.RADAR_READ,
  },
  {
    resourceKey: 'logs',
    titleTh: 'คลัง Log & พยานหลักฐาน',
    titleEn: 'Forensic Logs & WORM',
    read: PERMISSIONS.LOGS_READ,
    operate: PERMISSIONS.LOGS_INGEST,
  },
  {
    resourceKey: 'incidents',
    titleTh: 'เคสเหตุการณ์ (Incidents)',
    titleEn: 'Security Incidents',
    read: PERMISSIONS.INCIDENTS_READ,
    write: PERMISSIONS.INCIDENTS_WRITE,
    del: PERMISSIONS.INCIDENTS_DELETE,
  },
  {
    resourceKey: 'rules',
    titleTh: 'กฎตรวจจับ Sigma & MITRE Matrix',
    titleEn: 'Detection Rules & MITRE',
    read: PERMISSIONS.RULES_READ,
    write: PERMISSIONS.RULES_WRITE,
    del: PERMISSIONS.RULES_DELETE,
    operate: PERMISSIONS.DECODERS_READ,
  },
  {
    resourceKey: 'purple',
    titleTh: 'กฎจาก AI & Purple Team',
    titleEn: 'AI & Purple-Synthesized Rules',
    operate: PERMISSIONS.PURPLE_OPERATE,
  },
  {
    resourceKey: 'posture',
    titleTh: 'SCA & สแกนช่องโหว่ CVE',
    titleEn: 'SCA Posture & CVE',
    read: PERMISSIONS.POSTURE_READ,
    operate: PERMISSIONS.POSTURE_SCAN,
  },
  {
    resourceKey: 'agents',
    titleTh: 'Endpoint Agents & ตรวจไฟล์ FIM',
    titleEn: 'Endpoint Agents & FIM',
    read: PERMISSIONS.AGENTS_READ,
    write: PERMISSIONS.AGENTS_MANAGE,
    del: PERMISSIONS.AGENTS_DELETE,
  },
  {
    resourceKey: 'ai',
    titleTh: 'วิเคราะห์ภัยคุกคามด้วย AI',
    titleEn: 'AI Threat Intelligence',
    write: PERMISSIONS.AI_CONFIGURE,
    operate: PERMISSIONS.AI_ANALYZE,
  },
  {
    resourceKey: 'hunting',
    titleTh: 'ล่าภัยคุกคามอัตโนมัติ',
    titleEn: 'Autonomous Threat Hunting',
    operate: PERMISSIONS.HUNTING_RUN,
  },
  {
    resourceKey: 'ot',
    titleTh: 'สุขอนามัยและการเบี่ยงเบนของระบบ OT',
    titleEn: 'OT Hygiene & Drift',
    read: PERMISSIONS.OT_READ,
    write: PERMISSIONS.OT_MANAGE,
  },
  {
    resourceKey: 'compliance',
    titleTh: 'กฎหมาย ม.26 · PDPA · มาตรฐานสากล',
    titleEn: 'Compliance & Multi-Framework',
    read: PERMISSIONS.COMPLIANCE_READ,
    write: PERMISSIONS.COMPLIANCE_WRITE,
  },
  {
    resourceKey: 'audit',
    titleTh: 'บันทึกการตรวจเว็บ (Web Audit Trail)',
    titleEn: 'Web Activity Audit Trail',
    read: PERMISSIONS.AUDIT_READ,
    operate: PERMISSIONS.AUDIT_EXPORT,
  },
  {
    resourceKey: 'integrations',
    titleTh: 'ตัวเชื่อมต่อ Cloud & Docker Collectors',
    titleEn: 'Cloud & Docker Collectors',
    read: PERMISSIONS.INTEGRATIONS_READ,
    operate: PERMISSIONS.INTEGRATIONS_OPERATE,
  },
  {
    resourceKey: 'infrastructure',
    titleTh: 'ติดตั้ง Cluster · Surge · Cyber Range',
    titleEn: 'Deployment & Infrastructure',
    read: PERMISSIONS.DEPLOYMENT_READ,
    operate: PERMISSIONS.INFRA_OPERATE,
  },
  {
    resourceKey: 'users',
    titleTh: 'บัญชีผู้ใช้งาน (Users)',
    titleEn: 'User Accounts',
    read: PERMISSIONS.USERS_READ,
    write: PERMISSIONS.USERS_MANAGE,
    del: PERMISSIONS.USERS_DELETE,
    operate: PERMISSIONS.GROUPS_MANAGE,
  },
  {
    resourceKey: 'alerts',
    titleTh: 'ช่องทางแจ้งเตือน (Alert Webhooks)',
    titleEn: 'Outbound Alert Channels',
    read: PERMISSIONS.ALERTS_READ,
    write: PERMISSIONS.ALERTS_MANAGE,
    del: PERMISSIONS.ALERTS_DELETE,
  },
  {
    resourceKey: 'settings',
    titleTh: 'ตั้งค่าระบบ & OAuth 2.0 / OIDC SSO',
    titleEn: 'System Settings & OIDC SSO',
    read: PERMISSIONS.SETTINGS_READ,
    write: PERMISSIONS.SETTINGS_MANAGE,
    operate: PERMISSIONS.OIDC_MANAGE,
  },
];

export const PERMISSION_META_MAP: Record<string, PermissionMeta> = Object.fromEntries(
  PERMISSION_CATALOG_META.map((item) => [item.code, item])
);

export const DEFAULT_ROLE_PRESETS: Record<string, PermissionCode[]> = {
  Administrator: [...ALL_PERMISSION_CODES],
  SOCAnalyst: [
    PERMISSIONS.RADAR_READ,
    PERMISSIONS.LOGS_READ,
    PERMISSIONS.LOGS_INGEST,
    PERMISSIONS.INCIDENTS_READ,
    PERMISSIONS.INCIDENTS_WRITE,
    PERMISSIONS.RULES_READ,
    PERMISSIONS.DECODERS_READ,
    PERMISSIONS.POSTURE_READ,
    PERMISSIONS.POSTURE_SCAN,
    PERMISSIONS.AGENTS_READ,
    PERMISSIONS.AI_ANALYZE,
    PERMISSIONS.HUNTING_RUN,
    PERMISSIONS.OT_READ,
    PERMISSIONS.COMPLIANCE_READ,
  ],
  ComplianceAuditor: [
    PERMISSIONS.RADAR_READ,
    PERMISSIONS.LOGS_READ,
    PERMISSIONS.INCIDENTS_READ,
    PERMISSIONS.RULES_READ,
    PERMISSIONS.POSTURE_READ,
    PERMISSIONS.COMPLIANCE_READ,
    PERMISSIONS.AUDIT_READ,
    PERMISSIONS.AUDIT_EXPORT,
  ],
};

export const TAB_ORDER: readonly ActiveTab[] = [
  'radar',
  'hunting',
  'explorer',
  'graph',
  'mitre',
  'incidents',
  'rules',
  'decoders',
  'decoderStudio',
  'posture',
  'agents',
  'fim',
  'ot',
  'ai',
  'compliance',
  'audit',
  'deployment',
  'integrations',
  'settings',
];

export const SETTINGS_REQUIRED_PERMISSIONS: readonly PermissionCode[] = [
  PERMISSIONS.USERS_READ,
  PERMISSIONS.USERS_MANAGE,
  PERMISSIONS.USERS_DELETE,
  PERMISSIONS.GROUPS_MANAGE,
  PERMISSIONS.ALERTS_READ,
  PERMISSIONS.ALERTS_MANAGE,
  PERMISSIONS.ALERTS_DELETE,
  PERMISSIONS.SETTINGS_READ,
  PERMISSIONS.SETTINGS_MANAGE,
  PERMISSIONS.OIDC_MANAGE,
];

export function getEffectivePermissions(user: UserProfile | null): string[] {
  if (!user) return [];
  if (Array.isArray(user.permissions)) {
    return user.permissions;
  }
  const preset = DEFAULT_ROLE_PRESETS[user.role];
  return preset ? [...preset] : [];
}

export function hasPermission(user: UserProfile | null, permission: PermissionCode | string): boolean {
  if (!user) return false;
  const perms = getEffectivePermissions(user);
  return perms.includes(permission);
}

export function hasAnyPermission(
  user: UserProfile | null,
  permissions: readonly (PermissionCode | string)[]
): boolean {
  if (!user || permissions.length === 0) return false;
  const perms = getEffectivePermissions(user);
  return permissions.some((p) => perms.includes(p));
}

export function getRequiredPermissionForTab(tab: ActiveTab): PermissionCode | readonly PermissionCode[] {
  switch (tab) {
    case 'radar':
    case 'hunting':
    case 'graph':
      return PERMISSIONS.RADAR_READ;
    case 'mitre':
      return PERMISSIONS.RULES_READ;
    case 'explorer':
      return PERMISSIONS.LOGS_READ;
    case 'incidents':
      return PERMISSIONS.INCIDENTS_READ;
    case 'rules':
      return PERMISSIONS.RULES_READ;
    case 'decoders':
      return PERMISSIONS.DECODERS_READ;
    case 'decoderStudio':
      return PERMISSIONS.SETTINGS_MANAGE;
    case 'posture':
      return PERMISSIONS.POSTURE_READ;
    case 'agents':
    case 'fim':
      return PERMISSIONS.AGENTS_READ;
    case 'ot':
      return PERMISSIONS.OT_READ;
    case 'ai':
      return PERMISSIONS.AI_ANALYZE;
    case 'compliance':
      return PERMISSIONS.COMPLIANCE_READ;
    case 'audit':
      return PERMISSIONS.AUDIT_READ;
    case 'deployment':
      return PERMISSIONS.DEPLOYMENT_READ;
    case 'integrations':
      return PERMISSIONS.INTEGRATIONS_READ;
    case 'settings':
      return SETTINGS_REQUIRED_PERMISSIONS;
  }
}

export function canAccessTab(user: UserProfile | null, tab: ActiveTab): boolean {
  const req = getRequiredPermissionForTab(tab);
  if (typeof req === 'string') {
    return hasPermission(user, req);
  }
  return hasAnyPermission(user, req);
}

export function getFirstAllowedTab(user: UserProfile | null): ActiveTab | null {
  for (const tab of TAB_ORDER) {
    if (canAccessTab(user, tab)) {
      return tab;
    }
  }
  return null;
}

export function formatRequiredPermissions(tab: ActiveTab): string[] {
  const req = getRequiredPermissionForTab(tab);
  return typeof req === 'string' ? [req] : [...req];
}
