import { S } from './state.js';
import { getAuthHeaders } from './auth.js';
import { escapeHtml, showToast } from './ui.js';

export async function loadRoster(branchId, signal) {
    if (!branchId) return { characters: [], groups: [] };
    const query = new URLSearchParams({ branchId, withGroups: '1' });
    const response = await fetch('/api/manager/characters?' + query, { headers: getAuthHeaders(), signal });
    if (!response.ok) throw new Error('加载特工档案失败');
    const payload = await response.json();
    // 服务端尚未更新时，保留原有的档案浏览和按姓名选人。
    if (Array.isArray(payload)) return { characters: payload, groups: null };
    const { characters, groups } = payload;
    const byId = new Map(characters.map(c => [c.id, c]));
    characters.forEach(c => c.groupNames = []);
    for (const group of groups) {
        for (const id of group.memberIds) byId.get(id)?.groupNames.push(group.name);
    }
    return { characters, groups };
}

export function matchesGroup(character, query) {
    return character.groupNames?.some(name => name.toLowerCase().includes(query));
}

export function groupLabels(character) {
    if (!character.groupNames?.length) return '';
    return `<span class="ag-labels">${character.groupNames.map(name =>
        `<span>${escapeHtml(name)}</span>`).join('')}</span>`;
}

export function renderGroupTools(branchId, groups, characters, reload) {
    const bar = document.getElementById('agentGroups');
    const create = document.getElementById('createAgentGroup');
    const open = group => {
        if (!groups) return showToast('请重启服务并刷新页面以启用编组');
        openEditor(branchId, group, characters, reload);
    };
    create.disabled = !branchId;
    create.onclick = () => open(null);
    bar.replaceChildren();
    for (const group of groups || []) {
        const button = document.createElement('button');
        button.type = 'button';
        button.title = '编辑编组 ' + group.name;
        button.innerHTML = `${escapeHtml(group.name)} <span>${group.memberIds.length} 人</span><i class="fas fa-pen"></i>`;
        button.onclick = () => open(group);
        bar.append(button);
    }
}

function openEditor(branchId, group, characters, reload) {
    const selected = new Set(group?.memberIds);
    const dialog = document.createElement('dialog');
    dialog.className = 'ag-editor';
    dialog.setAttribute('aria-labelledby', 'agTitle');
    dialog.innerHTML = `<form>
        <div class="ag-heading">
            <h3 id="agTitle"><i class="fas fa-users"></i>${group ? '编辑编组' : '新建编组'}</h3>
            <button type="button" aria-label="关闭" data-close>×</button>
        </div>
        <label for="agName">编组名称</label>
        <input id="agName" type="text" maxlength="40" placeholder="例如，夜班调查组" required autofocus>
        <div class="ag-heading">
            <label for="agQuery">选择特工 <output aria-live="polite"></output></label>
            <button type="button" data-select></button>
        </div>
        <input id="agQuery" type="search" placeholder="搜索特工、玩家或已有编组">
        <div class="ag-members"></div>
        <div role="alert"></div>
        <div class="ag-actions">
            ${group ? '<button type="button" data-delete>删除编组</button>' : ''}
            <button type="button" data-close>取消</button>
            <button type="submit">保存编组</button>
        </div>
    </form>`;
    const form = dialog.querySelector('form');
    const name = form.querySelector('#agName');
    const search = form.querySelector('#agQuery');
    const members = form.querySelector('.ag-members');
    const toggle = form.querySelector('[data-select]');
    const error = form.querySelector('[role="alert"]');
    name.value = group?.name || '';

    // 搜索只改变可见名单，之前勾选的特工保留。
    const sorted = [...characters].sort((a, b) => Number(selected.has(b.id)) - Number(selected.has(a.id)));
    const rows = sorted.map(c => {
        const row = document.createElement('label');
        row.innerHTML = `<input type="checkbox"><span>${escapeHtml(c.name)}</span><small>${escapeHtml(c.ownerName)}</small>`;
        const box = row.querySelector('input');
        box.checked = selected.has(c.id);
        box.onchange = () => {
            if (box.checked) selected.add(c.id);
            else selected.delete(c.id);
            updateCount();
        };
        members.append(row);
        return { c, row, box };
    });
    const empty = document.createElement('p');
    empty.textContent = '没有匹配的特工';
    members.append(empty);
    let visible = rows;
    function updateCount() {
        form.querySelector('output').value = `已选 ${selected.size} 人`;
        toggle.disabled = !visible.length;
        toggle.textContent = visible.length && visible.every(({ box }) => box.checked)
            ? '取消选中当前列表' : '全选当前列表';
    }
    search.onkeydown = event => {
        if (event.key === 'Enter' && !event.isComposing) event.preventDefault();
    };
    search.oninput = () => {
        const q = search.value.trim().toLowerCase();
        visible = rows.filter(({ c, row }) => {
            row.hidden = ![c.name, c.ownerName].some(s => s?.toLowerCase().includes(q)) && !matchesGroup(c, q);
            return !row.hidden;
        });
        empty.hidden = !!visible.length;
        members.scrollTop = 0;
        updateCount();
    };
    toggle.onclick = () => {
        const check = visible.some(({ box }) => !box.checked);
        for (const { c, box } of visible) {
            box.checked = check;
            if (check) selected.add(c.id);
            else selected.delete(c.id);
        }
        updateCount();
    };
    search.oninput();

    async function submit(method) {
        if (branchId !== S.currentBranchId) {
            error.textContent = '分部已切换，请重新打开编组';
            return;
        }
        const controls = form.querySelectorAll('button, input');
        controls.forEach(el => el.disabled = true);
        error.textContent = '';
        try {
            const path = '/api/manager/branch/' + encodeURIComponent(branchId) + '/agent-groups';
            const response = await fetch(path + (group ? '/' + group.id : ''), {
                method, headers: getAuthHeaders(),
                body: method === 'DELETE' ? undefined : JSON.stringify({ name: name.value.trim(), memberIds: [...selected] })
            });
            const data = await response.json();
            if (!response.ok || !data.success) throw new Error(data.message || '保存失败');
            dialog.close();
            showToast(method === 'DELETE' ? '已删除编组' : '已保存编组', true);
            reload();
        } catch (e) {
            error.textContent = e.message;
            controls.forEach(el => el.disabled = false);
            updateCount();
        }
    }
    form.onsubmit = event => {
        event.preventDefault();
        submit(group ? 'PUT' : 'POST');
    };
    if (group) form.querySelector('[data-delete]').onclick = () => {
        if (confirm(`删除编组「${group.name}」？特工档案和已加入的任务将保留。`)) submit('DELETE');
    };
    form.querySelectorAll('[data-close]').forEach(button => button.onclick = () => dialog.close());
    dialog.onclose = () => dialog.remove();
    document.body.append(dialog);
    dialog.showModal();
}
