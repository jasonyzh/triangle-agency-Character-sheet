/* 邀请码管理（经理/超管）：生成 / 列表 / 删除未使用 */
import { S } from './state.js';
import { getAuthHeaders } from './auth.js';
import { showToast, escapeHtml } from './ui.js';

async function loadInvites() {
    try {
        const res = await fetch('/api/manager/invites', { headers: getAuthHeaders() });
        const data = await res.json();
        renderInvites(data.success ? (data.invites || []) : []);
    } catch (e) {
        renderInvites([]);
    }
}

function renderInvites(list) {
    const container = document.getElementById('inviteList');
    if (!container) return;

    if (!list.length) {
        container.innerHTML = `<div class="inv-empty"><i class="fas fa-ticket-alt" style="font-size:42px;margin-bottom:12px;opacity:.3;"></i><p>还没有邀请码，点击上方「生成邀请码」创建</p></div>`;
        return;
    }

    container.innerHTML = list.map(inv => {
        const created = new Date(inv.created_at).toLocaleString('zh-CN');
        const used = !!inv.used_by;
        const usedInfo = used
            ? `<span class="inv-badge used">已使用 · ${escapeHtml(inv.used_by_username || ('用户' + inv.used_by))}</span>`
            : `<span class="inv-badge unused">未使用</span>`;
        const actions = used
            ? `<span class="inv-usedat">${new Date(inv.used_at).toLocaleString('zh-CN')}</span>`
            : `<button class="inv-btn copy" onclick="copyInviteCode('${escapeHtml(inv.code)}')"><i class="fas fa-copy"></i> 复制</button>
               <button class="inv-btn del" onclick="deleteInvite('${escapeHtml(inv.code)}')"><i class="fas fa-trash-alt"></i></button>`;
        return `
            <div class="inv-item ${used ? 'is-used' : ''}">
                <code class="inv-code">${escapeHtml(inv.code)}</code>
                ${usedInfo}
                <span class="inv-created"><i class="fas fa-clock"></i> ${created}</span>
                <span class="inv-actions">${actions}</span>
            </div>
        `;
    }).join('');
}

async function createInvite() {
    try {
        const res = await fetch('/api/manager/invite', { method: 'POST', headers: getAuthHeaders() });
        const data = await res.json();
        if (data.success) {
            showToast('邀请码已生成：' + data.code, 'success');
            if (navigator.clipboard && navigator.clipboard.writeText) {
                navigator.clipboard.writeText(data.code).catch(function () {});
            }
            await loadInvites();
        } else {
            showToast(data.message || '生成失败', 'error');
        }
    } catch (e) {
        showToast('生成失败', 'error');
    }
}

async function deleteInvite(code) {
    if (!confirm('确定删除这个未使用的邀请码吗？')) return;
    try {
        const res = await fetch('/api/manager/invite/' + encodeURIComponent(code), { method: 'DELETE', headers: getAuthHeaders() });
        const data = await res.json();
        if (data.success) {
            showToast('已删除', 'success');
            await loadInvites();
        } else {
            showToast(data.message || '删除失败', 'error');
        }
    } catch (e) {
        showToast('删除失败', 'error');
    }
}

function copyInviteCode(code) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(code).then(function () { showToast('已复制：' + code, 'success'); }).catch(function () { showToast(code, 'success'); });
    } else {
        showToast('邀请码：' + code, 'success');
    }
}

function initInvitePane() {
    const gen = document.getElementById('inviteGenBtn');
    if (!gen || gen.dataset.bound) return;
    gen.dataset.bound = '1';
    gen.addEventListener('click', createInvite);
    document.getElementById('inviteRefreshBtn').addEventListener('click', loadInvites);
}

export { loadInvites, createInvite, deleteInvite, copyInviteCode, initInvitePane };
