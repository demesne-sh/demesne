const $ = id => document.getElementById(id);
let state, model, selected, active = 0, revision = 0, valid = false, polling = false;
const drafts = new Map();
const el = (tag, text, className) => {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
};
async function api(path, body) {
  if (globalThis.demesneAdapter) return globalThis.demesneAdapter.request(path, body);
  const response = await fetch(`/api/${path}`, {method: body ? 'POST' : 'GET', headers: {'X-Demesne':'1', ...(body ? {'Content-Type':'application/json'} : {})}, body: body ? JSON.stringify(body) : undefined});
  const result = await response.json();
  if (!response.ok) throw new Error(result.error || response.statusText);
  return result;
}
function status(text, error = false) { $('status').textContent = text; $('status').className = error ? 'error' : ''; }
function current() { return state.files[active]; }
function changed() { return $('source').value !== current().text; }
function payload() { return {path:current().path, original:current().text, text:$('source').value}; }
function dirty() {
  $('lines').textContent = $('source').value.split('\n').map((_, i) => i + 1).join('\n');
  $('dirty').textContent = changed() ? 'Unsaved changes' : 'Saved';
  $('save').disabled = !changed() || !valid;
}
function remember() { if (state) drafts.set(current().path, $('source').value); }
function choose(index) {
  remember(); active = index; revision++;
  $('files').value = String(index);
  $('source').value = drafts.get(current().path) ?? current().text;
  validate();
}
function locate(source) {
  if (!source?.file || !source.line) return;
  const index = state.files.findIndex(f => f.path === source.file);
  if (index < 0) return;
  choose(index);
  const text = $('source').value, lines = text.split('\n');
  const start = lines.slice(0, source.line - 1).reduce((n, l) => n + l.length + 1, 0);
  $('source').focus(); $('source').setSelectionRange(start, start + (lines[source.line - 1]?.length || 0));
  $('source').scrollTop = Math.max(0, (source.line - 5) * parseFloat(getComputedStyle($('source')).lineHeight));
  $('location').textContent = `${source.file}:${source.line}`;
}
function sourceButton(source) {
  const button = el('button','Source ↗'); button.onclick = () => locate(source); return button;
}
function tree(node, depth = 0) {
  const list = el('ul',undefined,'tree'), item = el('li');
  const title = el('span',node.op === 'leaf' ? (node.label || node.text) : node.op.toUpperCase(),node.op === 'leaf' ? 'term' : 'operator');
  if (node.children.length && (depth >= 2 || node.children.length > 6)) {
    const fold = el('details',undefined,'tree-fold'), summary = el('summary');
    summary.append(title,el('small',`${node.children.length} branches`)); fold.append(summary);
    fold.ontoggle = () => { if (fold.open && fold.childElementCount === 1) for (const child of node.children) fold.append(tree(child,depth+1)); };
    item.append(fold);
  } else {
    item.append(title);
    for (const child of node.children) item.append(tree(child,depth+1));
  }
  list.append(item); return list;
}
function ruleText(node, depth = 0) {
  if (depth > 64) throw new Error('Rule nesting exceeds 64 levels.');
  const children = node.children.map(child => ruleText(child,depth+1));
  if (node.op === 'leaf') return children.length ? `${node.label}(${children[0]})` : node.text;
  if (node.op === 'not') return `not (${children[0]})`;
  return `(${children.join(node.op === 'and' ? ' and ' : ' + ')})`;
}
function ruleAt(root, path) { return path.reduce((node,index) => node.children[index], root); }
function changeRule(root, action) {
  const copy = structuredClone(root), target = ruleAt(copy,action.path);
  const replace = value => {
    if (!action.path.length) return value;
    ruleAt(copy,action.path.slice(0,-1)).children[action.path.at(-1)] = value;
    return copy;
  };
  if (action.kind === 'operator') { target.op=action.op; return copy; }
  if (action.kind === 'not') return replace({op:'not',children:[target]});
  if (action.kind === 'unwrap') return replace(target.children[0]);
  if (action.kind === 'group') return replace({op:action.op,children:[target]});
  if (action.kind === 'remove') {
    if (!action.path.length) throw new Error('A permission must have a rule.');
    const parent = ruleAt(copy,action.path.slice(0,-1));
    if (parent.children.length < 2) throw new Error('Keep at least one branch in this group.');
    parent.children.splice(action.path.at(-1),1); return copy;
  }
  if (action.kind === 'reorder') {
    const parent=ruleAt(copy,action.path.slice(0,-1)), from=action.path.at(-1), to=from+action.offset;
    if (to >= 0 && to < parent.children.length) [parent.children[from],parent.children[to]]=[parent.children[to],parent.children[from]];
    return copy;
  }
  let item;
  if (action.from) {
    if (action.from.every((index,i) => action.path[i] === index)) throw new Error('A branch cannot move inside itself.');
    const parent=ruleAt(copy,action.from.slice(0,-1));
    if (parent.children.length < 2) throw new Error('Move the containing group, or add another branch first.');
    item=parent.children.splice(action.from.at(-1),1)[0];
  } else item={op:'leaf',text:action.term,label:action.term,children:[]};
  if (target.op === 'and' || target.op === 'or') target.children.push(item);
  else {
    const previous=structuredClone(target);
    Object.keys(target).forEach(key => delete target[key]);
    Object.assign(target,{op:action.op || 'and',children:[previous,item]});
  }
  return copy;
}
function visualEditor(object, permission) {
  const editor=el('details',undefined,'visual-editor'); editor.append(el('summary','Edit rule visually'));
  if (object.template) { editor.append(el('p','This rule comes from a shared template. Edit the template source to change all its objects.','muted'),sourceButton(permission.source)); return editor; }
  let root=structuredClone(permission.expression), history=[], picked=[], dragged, busy=false;
  const toolbar=el('div',undefined,'rule-toolbar'), undo=el('button','Undo'), apply=el('button','Apply to draft'), message=el('p',undefined,'muted');
  const palette=el('div',undefined,'rule-palette'), canvas=el('div',undefined,'rule-canvas'), preview=el('pre',undefined,'rule-preview');
  const term=el('input'); term.placeholder='Relation or term…'; term.setAttribute('aria-label','Rule term');
  const add=el('button','Add to selected branch');
  const perform = action => {
    if (busy) return;
    try { const next=changeRule(root,action); ruleText(next); history.push(root); root=next; picked=[]; draw(); message.textContent='Preview only · apply to validate the source draft'; }
    catch(error) { message.textContent=error.message; }
  };
  const button = (text,title,action) => { const b=el('button',text); b.title=title; b.setAttribute('aria-label',title); b.onclick=event => { event.stopPropagation(); perform(action); }; return b; };
  const render = (node,path,depth=0) => {
    const branch=el('div',undefined,'rule-branch'), row=el('div',undefined,'rule-node');
    if (JSON.stringify(path)===JSON.stringify(picked)) row.classList.add('picked');
    row.tabIndex=0; row.draggable=path.length>0; row.setAttribute('aria-label',`Rule branch ${node.op === 'leaf' ? node.label || node.text : node.op}`);
    row.onclick=event => { event.stopPropagation(); picked=path; draw(); };
    row.onkeydown=event => { if (event.target===row && (event.key==='Enter' || event.key===' ')) { event.preventDefault(); picked=path; draw(); } };
    row.ondragstart=event => { event.stopPropagation(); dragged={from:path}; event.dataTransfer.setData('text/plain',ruleText(node)); event.dataTransfer.effectAllowed='move'; };
    row.ondragover=event => { event.preventDefault(); event.stopPropagation(); row.classList.add('drop-target'); };
    row.ondragleave=() => row.classList.remove('drop-target');
    row.ondrop=event => { event.preventDefault(); event.stopPropagation(); row.classList.remove('drop-target'); if (dragged) perform({kind:'add',path,...dragged}); dragged=undefined; };
    const label=el('span',node.op==='leaf' ? node.label || node.text : node.op.toUpperCase(),'rule-label'); row.append(el('span','⠿','drag-handle'),label);
    const controls=el('div',undefined,'rule-controls');
    if (node.op==='and' || node.op==='or') controls.append(button(node.op==='and'?'OR':'AND','Change group operator',{kind:'operator',path,op:node.op==='and'?'or':'and'}));
    controls.append(button('¬','Negate branch',{kind:'not',path}),button('+','Wrap in OR group',{kind:'group',path,op:'or'}));
    if (node.children.length===1 && node.op!=='leaf') controls.append(button('↥','Unwrap branch',{kind:'unwrap',path}));
    if (path.length) controls.append(button('↑','Move branch up',{kind:'reorder',path,offset:-1}),button('↓','Move branch down',{kind:'reorder',path,offset:1}),button('×','Remove branch',{kind:'remove',path}));
    row.append(controls); branch.append(row);
    if (node.children.length) {
      const children=el('div',undefined,'rule-children');
      const populate=() => { if (!children.childElementCount) node.children.forEach((child,index) => children.append(render(child,[...path,index],depth+1))); };
      if (depth>=1 || node.children.length>6) {
        const fold=el('details'), summary=el('summary',`${node.children.length} branches`); fold.append(summary,children); fold.ontoggle=() => { if (fold.open) populate(); }; branch.append(fold);
      } else { populate(); branch.append(children); }
    }
    return branch;
  };
  const draw = () => { canvas.replaceChildren(render(root,[])); preview.textContent=ruleText(root); undo.disabled=!history.length || busy; apply.disabled=!history.length || busy; };
  for (const relation of object.relations) {
    const b=el('button',relation.name,'chip'); b.draggable=true; b.title=`Drag to a branch, or click to add to the selected branch · ${relation.via}`;
    b.ondragstart=event => { dragged={term:relation.name}; event.dataTransfer.setData('text/plain',relation.name); event.dataTransfer.effectAllowed='copy'; };
    b.ondragend=() => { dragged=undefined; };
    b.onclick=() => perform({kind:'add',path:picked,term:relation.name}); palette.append(b);
  }
  add.onclick=() => { if (term.value.trim()) perform({kind:'add',path:picked,term:term.value.trim()}); };
  undo.onclick=() => { root=history.pop(); picked=[]; draw(); };
  apply.onclick=async () => {
    if (!valid) { message.textContent='Resolve the source errors before applying a visual edit.'; return; }
    const index=state.files.findIndex(file=>file.path===permission.source.file);
    if (index!==active) { message.textContent='Open this rule’s source file first, then reopen its visual editor.'; locate(permission.source); return; }
    const before=$('source').value, sequence=++revision; busy=true; draw();
    try {
      const result=await api('edit',{...payload(),object:object.name,verb:permission.name,expected:permission.expression.text,replacement:ruleText(root)});
      if (sequence!==revision || before!==$('source').value) throw new Error('The source changed during this edit. Reopen the visual editor and try again.');
      $('source').value=result.files[active].text; remember(); accept(result); status('Visual edit applied to draft');
    } catch(error) { message.textContent=error.message; }
    finally { busy=false; draw(); }
  };
  toolbar.append(undo,apply); palette.append(term,add);
  editor.append(el('p','Drag relations onto branches, or move branches between groups. Click a branch to select it. Keyboard controls provide the same edits.','muted'),palette,toolbar,canvas,preview,message);
  editor.ontoggle=() => { if (editor.open && !canvas.childElementCount) draw(); };
  return editor;
}

function card(name, detail, source) {
  const node = el('button',undefined,'model-card'); node.append(el('strong',name),el('small',detail)); node.onclick = () => locate(source); return node;
}
function renderMap() {
  if (!model) return;
  $('version').textContent = `v${model.compilerVersion}`;
  $('summary').textContent = `${model.objects.length} objects · ${model.subjects.length} subjects · ${model.levels.length} levels`;
  const topology = el('div'), objects = el('div');
  topology.append(el('div','Topology & subjects','column-title')); objects.append(el('div','Objects','column-title'));
  for (const l of model.levels) topology.append(card(l.name, `${l.parents.length ? l.parents.join(', ') + ' → ' : ''}${l.name}${l.virtual ? ' · virtual' : ''}`, l.source));
  for (const s of model.subjects) topology.append(card(s.name,`Subject at ${s.anchor} · claim ${s.identifies}`,s.source));
  for (const r of model.roleStores) topology.append(card(r.name,'Role store',r.source));
  const filter = $('filter').value.toLowerCase();
  for (const o of model.objects.filter(o => `${o.name} ${o.table}`.toLowerCase().includes(filter))) {
    const node = card(o.name,`${o.scoped.join(' → ')} · ${o.permissions.length} permissions`,o.source);
    if (o.name === selected) node.classList.add('selected');
    node.onclick = () => { selected = o.name; renderMap(); renderDetail(); };
    objects.append(node);
  }
  $('map').replaceChildren(objects,topology);
}
function explanation(o, permission) {
  const details = el('details'); details.append(el('summary','Explain access to a row'));
  if (!state.database) { details.append(el('p','Start visualise with --database and DATABASE_URL to query live policies.','muted')); return details; }
  const form = el('form',undefined,'explain-form');
  const idLabel = el('label','Row ID'), id = el('input'); id.required = true; idLabel.append(id);
  const claimsLabel = el('label','Caller claims (JSON)'), claims = el('textarea'); claims.value = '{}'; claimsLabel.append(claims);
  const submit = el('button','Explain saved spec'), output = el('div',undefined,'evidence'); submit.type = 'submit';
  form.append(idLabel,claimsLabel,el('p','Uses the saved spec to locate the table. Shows live policies; deployment correspondence is unverified. Hidden and absent rows are indistinguishable.','muted'),submit,output);
  form.onsubmit = async event => {
    event.preventDefault(); submit.disabled = true; output.textContent = 'Checking live RLS…';
    try {
      const result = await api('explain',{object:o.name,verb:permission.name,id:id.value,claims:JSON.parse(claims.value)});
      output.replaceChildren(el('strong', result.decision === 'visible' ? 'Visible to this caller' : 'Absent or hidden'));
      for (const p of result.policies) {
        const evidence = el('details'); evidence.append(el('summary',`${p.result === null ? 'NULL' : p.result ? '✓' : '✗'} ${p.name} · ${p.permissive ? 'permissive' : 'restrictive'}`),el('pre',p.expression)); output.append(evidence);
      }
      if (result.branches?.length) {
        output.append(el('h3','Standalone branch checks'),el('p','Compiled from the supplied spec with containment and guards. These independent checks do not combine into the live decision; quantified bodies stay in their scope.','muted'));
        for (const b of result.branches) {
          const item=el('details'), outcome=b.unavailable ? 'Unavailable' : b.result===null ? 'NULL' : b.result ? '✓' : '✗';
          item.append(el('summary',`${outcome} · ${b.path.length ? b.path.join('.') : 'root'} · ${b.rule}`),el('pre',b.unavailable || b.expression)); output.append(item);
        }
      }
      if (result.relationships?.length) {
        output.append(el('h3','Visible relationship records'),el('p','Linked records visible to this caller, not a list of grants that proved access. RLS can hide other records.','muted'));
        for (const r of result.relationships) {
          const item=el('details'); item.append(el('summary',`${r.name} · ${r.unavailable ? 'unavailable' : r.records.length+' records'}${r.truncated ? ' · first 25' : ''}`));
          if (r.unavailable) item.append(el('p',r.unavailable,'muted'));
          for (const record of r.records) item.append(el('pre',JSON.stringify(JSON.parse(record),null,2)));
          output.append(item);
        }
      }
      if (result.truncated) output.append(el('p','This model exceeds the diagnostic limit. Showing up to 64 branches and 32 relationships.','muted'));
      output.append(el('p',`Database snapshot ${result.snapshot}. Policy results are diagnostic observations, not an execution trace.`, 'muted'));
    } catch (error) { output.textContent = error.message; }
    finally { submit.disabled = false; }
  };
  details.append(form); return details;
}
function renderDetail() {
  const o = model?.objects.find(o => o.name === selected);
  if (!o) { $('detail').replaceChildren(el('p','Select an object to explore its permissions.','muted')); return; }
  $('crumb').textContent = o.name;
  const content = [el('h2',o.name),el('p',`Table ${o.table}${o.template ? ' · expanded from template ' + o.template : ''}`,'muted')];
  const relations = el('details',undefined,'relationships'); relations.append(el('summary',`${o.relations.length} relationships`));
  for (const r of o.relations) {
    const item=el('details'), heading=el('summary',`${r.name} → ${r.subjects.join(' | ')} · ${r.via}`), fields=el('dl');
    for (const field of r.details || []) fields.append(el('dt',field.name),el('dd',field.value));
    for (const name of r.subjects) {
      const subject=model.subjects.find(s=>s.name===name);
      if (subject) fields.append(el('dt',`Subject ${name}`),el('dd',`Claim ${subject.identifies} · anchored at ${subject.anchor}`));
    }
    item.append(heading,fields,sourceButton(r.source));
    if (r.target) { const link=el('button',`Explore ${r.target} →`); link.onclick=()=>{selected=r.target; renderMap(); renderDetail();}; item.append(link); }
    relations.append(item);
  }
  const incoming=model.objects.flatMap(other=>other.relations.filter(r=>r.target===o.name).map(r=>({object:other.name,relation:r.name})));
  if (incoming.length) {
    const links=el('details'); links.append(el('summary',`${incoming.length} incoming relationships`));
    for (const edge of incoming) { const b=el('button',`${edge.object}.${edge.relation} → ${o.name}`,'chip'); b.onclick=()=>{selected=edge.object;renderMap();renderDetail();}; links.append(b); }
    relations.append(links);
  }
  content.push(relations,el('p','The rule tree shows the declared expression. Compiled conditions also include containment, reach and subject guards.','muted'));
  for (const p of o.permissions) {
    const block = el('article',undefined,'permission'), head = el('div',undefined,'permission-head');
    head.append(el('strong',p.name),sourceButton(p.source));
    block.append(head,el('p',`${p.layers.map(l => '@'+l).join(' ')}${p.maps ? ' · '+p.maps.toUpperCase() : ''}${p.predicateOnly ? ' · predicate only' : ''}`,'muted'),tree(p.expression));
    block.append(visualEditor(o,p));
    if (p.guard) block.append(el('p', `Guard on eligible terms: ${p.guard}`, 'muted'));
    for (const a of o.admissions.filter(a => a.operations.includes(p.maps))) block.append(el('h3','Additional admission'),tree(a.expression),sourceButton(a.source));
    for (const r of o.requires.filter(r => r.verb === p.name)) block.append(el('h3','Required'),tree(r.expression),sourceButton(r.source));
    const policies = o.policies.filter(q => q.operation.toLowerCase() === p.maps);
    if (policies.length) {
      const sql = el('details'); sql.append(el('summary','Compiled policy conditions'));
      for (const q of policies) {
        sql.append(el('p',`${q.name} · ${q.restrictive ? 'restrictive' : 'permissive'}`));
        if (q.using) sql.append(el('h3','USING'),el('pre',q.using));
        if (q.check) sql.append(el('h3','WITH CHECK'),el('pre',q.check));
      }
      block.append(sql);
    }
    if (p.maps === 'select' && !p.predicateOnly) block.append(explanation(o,p));
    content.push(block);
  }
  $('detail').replaceChildren(...content);
}
function accept(result) {
  valid = Boolean(result.model);
  $('diagnostics').textContent = result.error || result.model?.warnings.join('\n') || '';
  if (result.model) { model = result.model; if (!model.objects.some(o => o.name === selected)) selected = model.objects[0]?.name; renderMap(); renderDetail(); status(changed() ? 'Valid draft · unsaved preview' : (globalThis.demesneAdapter ? 'Valid spec' : 'Valid spec · watching files')); }
  else status('The spec has errors. The diagram shows the last valid model.',true);
  dirty();
}
async function validate() {
  const sequence = ++revision; valid = false; dirty();
  try { const result = await api('validate',payload()); if (sequence === revision) accept(result); }
  catch (error) { if (sequence === revision) { status(error.message,true); $('diagnostics').textContent = error.message; dirty(); } }
}
async function load() {
  revision++; state = await api('state'); drafts.clear(); active = 0;
  $('files').replaceChildren(...state.files.map((f,i) => { const option=el('option',f.path); option.value=String(i); option.textContent=f.path.split('/').at(-1); option.title=f.path; return option; }));
  $('source').value = current().text; accept(state);
}
let timer;
$('source').oninput = () => { revision++; valid=false; dirty(); clearTimeout(timer); timer=setTimeout(validate,300); };
$('source').onscroll = () => { $('lines').scrollTop = $('source').scrollTop; };
$('source').onkeydown = event => {
  if (event.key === 'Escape') { $('source').blur(); return; }
  if (event.key !== 'Tab' || event.shiftKey) return;
  event.preventDefault();
  const input = $('source'); input.setRangeText('  ', input.selectionStart, input.selectionEnd, 'end'); input.dispatchEvent(new Event('input'));
};
document.addEventListener('keydown', event => {
  if ((event.metaKey || event.ctrlKey) && event.key === 's') { event.preventDefault(); if (!$('save').disabled) $('save').click(); }
  if (event.key === '/' && !['INPUT','TEXTAREA','SELECT'].includes(document.activeElement.tagName)) { event.preventDefault(); $('filter').focus(); }
});
$('files').onchange = () => choose(Number($('files').value));
$('filter').oninput = renderMap;
$('reload').onclick = async () => { remember(); if ([...drafts].some(([p,t]) => state.files.find(f => f.path === p)?.text !== t) && !confirm('Discard unsaved edits and reload all files?')) return; try { await load(); } catch(error) { status(error.message,true); } };
$('save').onclick = () => {
  const before=current().text.split('\n'), after=$('source').value.split('\n'); let start=0,end=0;
  while(start<before.length && start<after.length && before[start]===after[start]) start++;
  while(end<before.length-start && end<after.length-start && before[before.length-1-end]===after[after.length-1-end]) end++;
  $('diff').textContent = `@@ ${current().path} line ${start+1} @@\n` + before.slice(start,before.length-end).map(l=>'- '+l).concat(after.slice(start,after.length-end).map(l=>'+ '+l)).join('\n');
  $('review').showModal();
};
$('cancel').onclick = () => $('review').close();
$('confirm').onclick = async () => {
  $('confirm').disabled = true;
  try { const saved=await api('save',payload()); state.files[active]=saved.files[active]; drafts.set(current().path,current().text); $('review').close(); accept(saved); }
  catch(error) { $('review').close(); status(error.message,true); }
  finally { $('confirm').disabled=false; }
};
window.addEventListener('beforeunload',event => { remember(); if (state && [...drafts].some(([p,t])=>state.files.find(f=>f.path===p)?.text!==t)) { event.preventDefault(); event.returnValue=''; } });
setInterval(async () => {
  if (globalThis.demesneAdapter || !state || polling || document.hidden || $('review').open) return;
  polling=true;
  try {
    const diskRevision=await api('revision');
    if (diskRevision.revision === state.revision) return;
    const fresh=await api('state');
    if (fresh.files.some((f,i)=>f.text!==state.files[i]?.text)) {
      revision++;
      remember();
      if ([...drafts].some(([p,t])=>state.files.find(f=>f.path===p)?.text!==t)) { state.revision=fresh.revision; valid=false; dirty(); status('Files changed on disk. Reload to resolve the conflict; your draft is still in the editor.',true); }
      else { const previous=active; state=fresh; drafts.clear(); $('source').value=current().text; accept(fresh); $('files').value=String(previous); }
    } else { state.revision=fresh.revision;
    }
  } catch(error) { status(error.message,true); }
  finally { polling=false; }
},2000);
globalThis.demesneAdapter?.connect({
  reload: load,
  hasChanges: () => { remember(); return state && [...drafts].some(([path,text]) => state.files.find(file => file.path === path)?.text !== text); },
  report: message => status(message,true),
});
load().catch(error=>status(error.message,true));
