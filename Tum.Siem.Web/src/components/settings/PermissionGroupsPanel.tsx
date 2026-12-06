// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

import React, { useState } from 'react';
import {
  FolderLock,
  Plus,
  Trash2,
  ShieldCheck,
  UserPlus,
  UserMinus,
  Save,
  X,
  Users,
} from 'lucide-react';
import {
  operationsApi,
  type PermissionGroupItem,
  type UserAccountItem,
} from '../../api/operationsApi';
import type { PermissionDefinition } from '../../types/auth';
import type { Language } from '../../i18n/translations';
import { ALL_PERMISSION_CODES, PERMISSIONS } from '../../utils/permissions';
import { PermissionMatrixEditor } from './PermissionMatrixEditor';

interface PermissionGroupsPanelProps {
  lang: Language;
  groups: PermissionGroupItem[];
  users: UserAccountItem[];
  permissionCatalog: PermissionDefinition[];
  roleTemplates: Record<string, string[]>;
  onGroupsChanged: () => Promise<void>;
  onNotice: (notice: { type: 'success' | 'error'; text: string }) => void;
}

export const PermissionGroupsPanel: React.FC<PermissionGroupsPanelProps> = ({
  lang,
  groups,
  users,
  permissionCatalog,
  roleTemplates,
  onGroupsChanged,
  onNotice,
}) => {
  const isTh = lang === 'th';
  const totalSlots = permissionCatalog.length || ALL_PERMISSION_CODES.length;

  // Create group form state
  const [newName, setNewName] = useState('');
  const [newDescription, setNewDescription] = useState('');
  const [newPermissions, setNewPermissions] = useState<string[]>([
    PERMISSIONS.RADAR_READ,
    PERMISSIONS.LOGS_READ,
  ]);
  const [newMembers, setNewMembers] = useState<string[]>([]);
  const [creating, setCreating] = useState(false);

  // Edit group modal state
  const [editingGroup, setEditingGroup] = useState<PermissionGroupItem | null>(null);
  const [editName, setEditName] = useState('');
  const [editDescription, setEditDescription] = useState('');
  const [editPermissions, setEditPermissions] = useState<string[]>([]);
  const [editMembers, setEditMembers] = useState<string[]>([]);
  const [saving, setSaving] = useState(false);

  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [busyKey, setBusyKey] = useState<string | null>(null);

  const toggleMember = (list: string[], setter: (next: string[]) => void, username: string) => {
    setter(list.includes(username) ? list.filter((u) => u !== username) : [...list, username]);
  };

  const handleCreateGroup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newName.trim()) return;
    setCreating(true);
    try {
      const created = await operationsApi.createPermissionGroup({
        name: newName.trim(),
        description: newDescription.trim(),
        permissions: newPermissions,
        memberUsernames: newMembers,
      });
      setNewName('');
      setNewDescription('');
      setNewPermissions([PERMISSIONS.RADAR_READ, PERMISSIONS.LOGS_READ]);
      setNewMembers([]);
      onNotice({
        type: 'success',
        text: isTh
          ? `สร้างกลุ่มสิทธิ์ "${created.name}" (${created.permissions.length} สิทธิ์, ${created.memberUsernames.length} สมาชิก) แล้ว`
          : `Created permission group "${created.name}".`,
      });
      await onGroupsChanged();
    } catch (err) {
      onNotice({
        type: 'error',
        text: err instanceof Error ? err.message : 'Unable to create permission group',
      });
    } finally {
      setCreating(false);
    }
  };

  const beginEditGroup = (group: PermissionGroupItem) => {
    setEditingGroup(group);
    setEditName(group.name);
    setEditDescription(group.description);
    setEditPermissions([...group.permissions]);
    setEditMembers([...group.memberUsernames]);
    setConfirmDeleteId(null);
  };

  const handleSaveEdit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editingGroup || !editName.trim()) return;
    setSaving(true);
    try {
      const updated = await operationsApi.updatePermissionGroup(editingGroup.groupId, {
        name: editName.trim(),
        description: editDescription.trim(),
        permissions: editPermissions,
        memberUsernames: editMembers,
      });
      setEditingGroup(null);
      onNotice({
        type: 'success',
        text: isTh
          ? `อัปเดตกลุ่ม "${updated.name}" (${updated.permissions.length} สิทธิ์, ${updated.memberUsernames.length} สมาชิก) แล้ว`
          : `Updated permission group "${updated.name}".`,
      });
      await onGroupsChanged();
    } catch (err) {
      onNotice({
        type: 'error',
        text: err instanceof Error ? err.message : 'Unable to update permission group',
      });
    } finally {
      setSaving(false);
    }
  };

  const handleQuickMemberChange = async (groupId: string, username: string, action: 'add' | 'remove') => {
    if (!username) return;
    const key = `${groupId}:${action}:${username}`;
    setBusyKey(key);
    try {
      if (action === 'add') {
        await operationsApi.addUserToPermissionGroup(groupId, username);
      } else {
        await operationsApi.removeUserFromPermissionGroup(groupId, username);
      }
      await onGroupsChanged();
    } catch (err) {
      onNotice({
        type: 'error',
        text: err instanceof Error ? err.message : 'Failed updating group membership',
      });
    } finally {
      setBusyKey(null);
    }
  };

  const handleDeleteGroup = async (groupId: string, name: string) => {
    if (confirmDeleteId !== groupId) {
      setConfirmDeleteId(groupId);
      return;
    }
    setBusyKey(`del:${groupId}`);
    try {
      await operationsApi.deletePermissionGroup(groupId);
      setConfirmDeleteId(null);
      onNotice({
        type: 'success',
        text: isTh ? `ลบกลุ่มสิทธิ์ "${name}" แล้ว` : `Deleted permission group "${name}".`,
      });
      await onGroupsChanged();
    } catch (err) {
      onNotice({
        type: 'error',
        text: err instanceof Error ? err.message : 'Unable to delete group',
      });
    } finally {
      setBusyKey(null);
    }
  };

  return (
    <div className="space-y-5">
      {/* Existing Permission Groups Directory (Full Width) */}
      <section className="dispatch-surface overflow-hidden">
        <div className="px-4 py-3 border-b border-[var(--border-hairline)] flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <FolderLock className="w-4 h-4 text-[var(--accent-dispatch)] shrink-0" />
            <h2 className="text-sm font-semibold text-[var(--ink-primary)]">
              {isTh
                ? `กลุ่มสิทธิ์ RBAC (${groups.length} กลุ่ม)`
                : `RBAC Permission Groups (${groups.length})`}
            </h2>
          </div>
          <span className="text-[11px] text-[var(--ink-muted)]">
            {isTh ? 'สมาชิกในกลุ่มจะได้รับสิทธิ์รวมจากกลุ่มอัตโนมัติ' : 'Members inherit group permissions dynamically'}
          </span>
        </div>

        {groups.length === 0 ? (
          <div className="p-8 text-center text-xs text-[var(--ink-muted)]">
            {isTh
              ? 'ยังไม่มีกลุ่มสิทธิ์ — สามารถสร้างกลุ่มใหม่ทางด้านขวา แล้วเพิ่ม/ลดสิทธิ์และสมาชิกได้ทันที'
              : 'No permission groups yet. Create one using the form on the right.'}
          </div>
        ) : (
          <div className="divide-y divide-[var(--border-hairline)]">
            {groups.map((grp) => {
              const availableToAdd = users.filter(
                (u) => !grp.memberUsernames.some((m) => m.toLowerCase() === u.username.toLowerCase())
              );
              const isConfirmDelete = confirmDeleteId === grp.groupId;

              return (
                <div key={grp.groupId} className="p-4 space-y-3 text-xs">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2 flex-wrap">
                        <h3 className="text-sm font-semibold text-[var(--ink-primary)]">{grp.name}</h3>
                        <span className="font-tabular text-[10px] px-1.5 py-0.5 rounded bg-[var(--bg-well)] border border-[var(--border-hairline)] text-[var(--ink-muted)]">
                          {grp.groupId}
                        </span>
                        <span className="stamp stamp-info">
                          {grp.permissions.length}/{totalSlots} PERMS
                        </span>
                      </div>
                      {grp.description && (
                        <p className="text-[11px] text-[var(--ink-secondary)] mt-1">{grp.description}</p>
                      )}
                    </div>

                    <div className="flex items-center gap-1.5 shrink-0">
                      <button
                        type="button"
                        onClick={() => beginEditGroup(grp)}
                        className="px-2.5 py-1 rounded-[3px] bg-[var(--bg-elevated)] hover:bg-[var(--border-hairline)] border border-[var(--border-strong)] text-[11px] text-[var(--ink-primary)] inline-flex items-center gap-1 cursor-pointer"
                      >
                        <ShieldCheck className="w-3 h-3 text-[var(--accent-dispatch)]" />
                        <span>{isTh ? 'เพิ่ม/ลดสิทธิ์ & แก้ไข' : 'Edit & Perms'}</span>
                      </button>
                      {isConfirmDelete && (
                        <button
                          type="button"
                          onClick={() => setConfirmDeleteId(null)}
                          className="px-2 py-1 rounded-[3px] bg-[var(--bg-elevated)] border border-[var(--border-strong)] text-[11px] text-[var(--ink-secondary)] cursor-pointer"
                        >
                          {isTh ? 'ยกเลิก' : 'Cancel'}
                        </button>
                      )}
                      <button
                        type="button"
                        disabled={busyKey === `del:${grp.groupId}`}
                        onClick={() => void handleDeleteGroup(grp.groupId, grp.name)}
                        className={`px-2 py-1 rounded-[3px] text-[11px] font-semibold inline-flex items-center gap-1 cursor-pointer disabled:opacity-50 ${
                          isConfirmDelete
                            ? 'bg-[var(--state-critical)] text-[var(--bg-ground)]'
                            : 'bg-[var(--state-critical-tint)] text-[var(--state-critical)] border border-[var(--state-critical-border)]'
                        }`}
                      >
                        <Trash2 className="w-3 h-3" />
                        <span>{isConfirmDelete ? (isTh ? 'ยืนยันลบ' : 'Confirm') : isTh ? 'ลบกลุ่ม' : 'Delete'}</span>
                      </button>
                    </div>
                  </div>

                  {/* Permission preview pills */}
                  <div className="flex flex-wrap gap-1">
                    {grp.permissions.length === 0 ? (
                      <span className="text-[11px] text-[var(--ink-muted)]">
                        {isTh ? 'ไม่มีสิทธิ์ในกลุ่ม (0)' : 'No permissions assigned'}
                      </span>
                    ) : (
                      <>
                        {grp.permissions.slice(0, 6).map((code) => (
                          <span
                            key={code}
                            className="px-1.5 py-0.5 rounded-[2px] bg-[var(--bg-well)] border border-[var(--border-hairline)] font-tabular text-[10px] text-[var(--ink-secondary)]"
                          >
                            {code}
                          </span>
                        ))}
                        {grp.permissions.length > 6 && (
                          <span className="font-tabular text-[10px] text-[var(--ink-muted)] self-center">
                            +{grp.permissions.length - 6} more
                          </span>
                        )}
                      </>
                    )}
                  </div>

                  {/* Members add/remove strip */}
                  <div className="pt-2 border-t border-[var(--border-hairline)] flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="inline-flex items-center gap-1 text-[11px] text-[var(--ink-muted)] mr-1">
                        <Users className="w-3 h-3" />
                        {isTh ? 'สมาชิก:' : 'Members:'}
                      </span>
                      {grp.memberUsernames.length === 0 ? (
                        <span className="text-[11px] text-[var(--ink-muted)]">—</span>
                      ) : (
                        grp.memberUsernames.map((uname) => (
                          <span
                            key={uname}
                            className="inline-flex items-center gap-1 px-2 py-0.5 rounded-[3px] bg-[var(--bg-elevated)] border border-[var(--border-strong)] font-tabular text-[11px] text-[var(--ink-primary)]"
                          >
                            <span>{uname}</span>
                            <button
                              type="button"
                              title={isTh ? `นำ ${uname} ออกจากกลุ่ม` : `Remove ${uname}`}
                              disabled={busyKey === `${grp.groupId}:remove:${uname}`}
                              onClick={() => void handleQuickMemberChange(grp.groupId, uname, 'remove')}
                              className="text-[var(--state-critical)] hover:opacity-80 cursor-pointer disabled:opacity-40"
                            >
                              <UserMinus className="w-3 h-3" />
                            </button>
                          </span>
                        ))
                      )}
                    </div>

                    {availableToAdd.length > 0 && (
                      <div className="flex items-center gap-1">
                        <UserPlus className="w-3 h-3 text-[var(--accent-dispatch)]" />
                        <select
                          aria-label={isTh ? `เพิ่มสมาชิกเข้ากลุ่ม ${grp.name}` : `Add member to ${grp.name}`}
                          value=""
                          disabled={busyKey !== null}
                          onChange={(e) => {
                            if (e.target.value) {
                              void handleQuickMemberChange(grp.groupId, e.target.value, 'add');
                            }
                          }}
                          className="px-2 py-1 bg-[var(--bg-well)] border border-[var(--border-strong)] rounded-[3px] text-[11px] text-[var(--ink-primary)]"
                        >
                          <option value="">{isTh ? '+ เพิ่มสมาชิกเข้ากลุ่ม...' : '+ Add member...'}</option>
                          {availableToAdd.map((u) => (
                            <option key={u.username} value={u.username}>
                              {u.username} ({u.role})
                            </option>
                          ))}
                        </select>
                      </div>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* Create New Permission Group (Full Width so 4-column CRUD Matrix fits cleanly) */}
      <section className="dispatch-surface overflow-hidden">
        <div className="px-4 py-3 border-b border-[var(--border-hairline)] flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Plus className="w-4 h-4 text-[var(--accent-dispatch)] shrink-0" />
            <h2 className="text-sm font-semibold text-[var(--ink-primary)]">
              {isTh ? 'สร้างกลุ่มสิทธิ์ใหม่' : 'Create Permission Group'}
            </h2>
          </div>
          <span className="text-[11px] text-[var(--ink-muted)]">
            {isTh ? 'กำหนดสิทธิ์รายคอลัมน์ (ดู / เพิ่ม-แก้ไข / ลบ / ปฏิบัติการ)' : 'Toggle by cell, column header, or module row'}
          </span>
        </div>

        <form onSubmit={(e) => void handleCreateGroup(e)} className="p-4 space-y-4 text-xs">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <div>
              <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                {isTh ? 'ชื่อกลุ่มสิทธิ์ *' : 'Group Name *'}
              </label>
              <input
                type="text"
                required
                minLength={2}
                maxLength={80}
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
                placeholder={isTh ? 'เช่น SOC Tier-2 Responders หรือ Audit Export Team' : 'e.g. SOC Tier-2 Responders'}
                className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] rounded-[3px] text-xs text-[var(--ink-primary)]"
              />
            </div>

            <div>
              <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                {isTh ? 'คำอธิบายหน้าที่' : 'Description'}
              </label>
              <input
                type="text"
                maxLength={256}
                value={newDescription}
                onChange={(e) => setNewDescription(e.target.value)}
                placeholder={isTh ? 'ขอบเขตงานและเหตุผลในการรวมสิทธิ์' : 'Operational scope for this group'}
                className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] rounded-[3px] text-xs text-[var(--ink-primary)]"
              />
            </div>
          </div>

          <div>
            <label className="block text-[11px] text-[var(--ink-secondary)] mb-1.5">
              {isTh ? 'เลือกสมาชิกเริ่มต้นในกลุ่ม' : 'Initial Group Members'}
            </label>
            <div className="flex flex-wrap gap-2">
              {users.map((u) => {
                const checked = newMembers.includes(u.username);
                return (
                  <label
                    key={u.username}
                    className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-[3px] border cursor-pointer font-tabular ${
                      checked
                        ? 'bg-[var(--bg-elevated)] border-[var(--accent-dispatch)] text-[var(--ink-primary)]'
                        : 'bg-[var(--bg-well)] border-[var(--border-hairline)] text-[var(--ink-secondary)]'
                    }`}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() => toggleMember(newMembers, setNewMembers, u.username)}
                      className="accent-[var(--accent-dispatch)]"
                    />
                    <span>{u.username}</span>
                  </label>
                );
              })}
            </div>
          </div>

          <div className="pt-2 border-t border-[var(--border-hairline)]">
            <PermissionMatrixEditor
              lang={lang}
              selectedPermissions={newPermissions}
              onChange={setNewPermissions}
              roleTemplates={roleTemplates}
              catalog={permissionCatalog}
              mode="group"
            />
          </div>

          <button
            type="submit"
            disabled={creating}
            className="w-full px-4 py-2 rounded-[3px] bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] font-semibold text-xs cursor-pointer disabled:opacity-50"
          >
            {creating
              ? isTh ? 'กำลังสร้างกลุ่ม...' : 'Creating Group...'
              : isTh
              ? `สร้างกลุ่มสิทธิ์ (${newPermissions.length} สิทธิ์)`
              : `Create Group (${newPermissions.length} perms)`}
          </button>
        </form>
      </section>

      {/* Edit Group Permissions & Members Modal */}
      {editingGroup && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex items-center justify-center p-3 sm:p-6"
        >
          <button
            type="button"
            aria-label="Close group modal backdrop"
            tabIndex={-1}
            onClick={() => setEditingGroup(null)}
            className="fixed inset-0 bg-black/75 cursor-default"
          />
          <div
            className="relative z-10 w-full max-w-5xl max-h-[90vh] flex flex-col dispatch-surface border-[var(--border-strong)] overflow-hidden"
          >
            <div className="px-5 py-3.5 bg-[var(--bg-rail)] border-b border-[var(--border-hairline)] flex items-center justify-between gap-3">
              <div>
                <h3 className="text-sm font-semibold text-[var(--ink-primary)]">
                  {isTh ? 'แก้ไขกลุ่มสิทธิ์: ' : 'Edit Permission Group: '}
                  <span className="font-tabular text-[var(--accent-dispatch)]">{editingGroup.groupId}</span>
                </h3>
                <p className="text-[11px] text-[var(--ink-muted)]">
                  {isTh
                    ? 'เพิ่ม/ลดสิทธิ์และปรับรายชื่อสมาชิกได้ทันที — สมาชิกจะได้รับหรือถูกถอนสิทธิ์ตามกลุ่มโดยอัตโนมัติ'
                    : 'Add or remove permissions and members; changes apply immediately to member tokens.'}
                </p>
              </div>
              <button
                type="button"
                aria-label="Close group modal"
                onClick={() => setEditingGroup(null)}
                className="p-1.5 rounded-[3px] hover:bg-[var(--bg-elevated)] text-[var(--ink-secondary)] cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <form onSubmit={(e) => void handleSaveEdit(e)} className="flex-1 overflow-y-auto p-5 space-y-4 text-xs">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                    {isTh ? 'ชื่อกลุ่มสิทธิ์' : 'Group Name'}
                  </label>
                  <input
                    type="text"
                    required
                    minLength={2}
                    maxLength={80}
                    value={editName}
                    onChange={(e) => setEditName(e.target.value)}
                    className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] rounded-[3px] text-xs text-[var(--ink-primary)]"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-[var(--ink-secondary)] mb-1">
                    {isTh ? 'คำอธิบาย' : 'Description'}
                  </label>
                  <input
                    type="text"
                    maxLength={256}
                    value={editDescription}
                    onChange={(e) => setEditDescription(e.target.value)}
                    className="w-full px-3 py-2 bg-[var(--bg-well)] border border-[var(--border-strong)] rounded-[3px] text-xs text-[var(--ink-primary)]"
                  />
                </div>
              </div>

              <div>
                <label className="block text-[11px] text-[var(--ink-secondary)] mb-1.5">
                  {isTh ? 'สมาชิกในกลุ่ม (เพิ่ม/ลด)' : 'Group Members (Add / Remove)'}
                </label>
                <div className="flex flex-wrap gap-2">
                  {users.map((u) => {
                    const checked = editMembers.includes(u.username);
                    return (
                      <label
                        key={u.username}
                        className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-[3px] border cursor-pointer font-tabular ${
                          checked
                            ? 'bg-[var(--bg-elevated)] border-[var(--accent-dispatch)] text-[var(--ink-primary)]'
                            : 'bg-[var(--bg-well)] border-[var(--border-hairline)] text-[var(--ink-secondary)]'
                        }`}
                      >
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => toggleMember(editMembers, setEditMembers, u.username)}
                          className="accent-[var(--accent-dispatch)]"
                        />
                        <span>{u.username}</span>
                        <span className="text-[10px] text-[var(--ink-muted)]">({u.role})</span>
                      </label>
                    );
                  })}
                </div>
              </div>

              <PermissionMatrixEditor
                lang={lang}
                selectedPermissions={editPermissions}
                onChange={setEditPermissions}
                roleTemplates={roleTemplates}
                catalog={permissionCatalog}
                mode="group"
              />

              <div className="flex items-center justify-end gap-2 pt-3 border-t border-[var(--border-hairline)]">
                <button
                  type="button"
                  onClick={() => setEditingGroup(null)}
                  className="px-3.5 py-2 rounded-[3px] bg-[var(--bg-elevated)] border border-[var(--border-strong)] text-xs text-[var(--ink-primary)] cursor-pointer"
                >
                  {isTh ? 'ยกเลิก' : 'Cancel'}
                </button>
                <button
                  type="submit"
                  disabled={saving}
                  className="px-4 py-2 rounded-[3px] bg-[var(--accent-dispatch)] hover:bg-[var(--accent-dispatch-hover)] text-[var(--accent-dispatch-ink)] font-semibold text-xs inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
                >
                  <Save className="w-3.5 h-3.5" />
                  <span>
                    {saving
                      ? isTh ? 'กำลังบันทึก...' : 'Saving...'
                      : isTh ? `บันทึกกลุ่ม (${editPermissions.length} สิทธิ์)` : `Save Group (${editPermissions.length} perms)`}
                  </span>
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
