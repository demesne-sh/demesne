const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

function node() {
  return {value:'', textContent:'', disabled:false, children:[], classList:{add() {},remove() {}}, setAttribute() {}, append(...nodes) {this.children.push(...nodes);}, replaceChildren(...nodes) {this.children=nodes;}, get childElementCount() {return this.children.length;}, close() {}};
}

async function editor(files) {
  const nodes = new Map();
  const requests = [];
  const model = {compilerVersion:'test', objects:[], subjects:[], levels:[], roleStores:[], warnings:[]};
  const state = () => ({files:structuredClone(files), model, database:false});
  const get = id => { if (!nodes.has(id)) nodes.set(id,node()); return nodes.get(id); };
  const context = vm.createContext({
    structuredClone,
    document:{getElementById:get, createElement:node, addEventListener() {}},
    window:{addEventListener() {}},
    setInterval() {}, setTimeout() {}, clearTimeout() {},
    fetch:async (path, options) => {
      const body = options.body ? JSON.parse(options.body) : undefined;
      requests.push({path, body});
      let result = state(), ok = true;
      if (body?.original !== undefined) {
        const file = files.find(f => f.path === body.path);
        if (file.text !== body.original) { ok=false; result={error:'file changed on disk'}; }
        else if (path === '/api/save') { file.text=body.text; result=state(); }
      }
      return {ok, json:async () => result};
    }
  });
  vm.runInContext(fs.readFileSync(`${__dirname}/../src/visualise/assets/app.js`, 'utf8'), context);
  await new Promise(setImmediate);
  return {get, requests, run:code => vm.runInContext(code,context)};
}

test('saving one file preserves the original for a draft in another file', async () => {
  const files = [{path:'a.demesne',text:'original A'}, {path:'b.demesne',text:'original B'}];
  const ui = await editor(files);
  ui.run('choose(1)');
  ui.get('source').value='draft B';
  ui.run('choose(0)');
  ui.get('source').value='draft A';
  files[1].text='external edit B';
  await ui.get('confirm').onclick();
  assert.equal(files[0].text,'draft A');
  ui.run('choose(1)');
  await new Promise(setImmediate);
  assert.equal(ui.get('source').value,'draft B');
  assert.equal(ui.requests.at(-1).body.original,'original B');
  assert.equal(ui.get('save').disabled,true);
  assert.match(ui.get('status').textContent,/changed on disk/);
  assert.equal(files[1].text,'external edit B');
});

test('visual rules preserve grouping and safely move, negate and remove branches', async () => {
  const ui=await editor([{path:'a',text:'source'}]);
  ui.run("globalThis.rule={op:'and',children:[{op:'leaf',text:'viewer',children:[]},{op:'or',children:[{op:'leaf',text:'member',children:[]},{op:'leaf',text:'banned',children:[]}]}]}");
  assert.equal(ui.run('ruleText(rule)'),'(viewer and (member + banned))');
  ui.run("globalThis.moved=changeRule(rule,{kind:'add',from:[1,1],path:[]})");
  assert.equal(ui.run('ruleText(moved)'),'(viewer and (member) and banned)');
  assert.equal(ui.run('ruleText(rule)'),'(viewer and (member + banned))');
  assert.equal(ui.run("ruleText(changeRule(rule,{kind:'not',path:[1]}))"),'(viewer and not ((member + banned)))');
  assert.equal(ui.run("ruleText(changeRule(rule,{kind:'operator',path:[1],op:'and'}))"),'(viewer and (member and banned))');
  assert.equal(ui.run("ruleText(changeRule(rule,{kind:'remove',path:[1,1]}))"),'(viewer and (member))');
  assert.throws(()=>ui.run("changeRule(rule,{kind:'add',from:[1],path:[1,0]})"),/inside itself/);
  assert.throws(()=>ui.run("changeRule(rule,{kind:'remove',path:[]})"),/must have a rule/);
});


test('drag handlers add a palette relation and undo restores the visual preview', async () => {
  const ui=await editor([{path:'a',text:'source'}]);
  ui.run(`globalThis.visual=visualEditor({name:'document',relations:[{name:'owner',via:'column owner_id'}]},
    {name:'view',source:{file:'a'},expression:{op:'leaf',text:'viewer',children:[]}});
    visual.open=true; visual.ontoggle();
    globalThis.drag={preventDefault(){},stopPropagation(){},dataTransfer:{setData(){}}};
    visual.children[2].children[0].ondragstart(drag);
    visual.children[4].children[0].children[0].ondrop(drag);`);
  assert.equal(ui.run('visual.children[5].textContent'),'(viewer and owner)');
  assert.equal(ui.run('visual.children[3].children[1].disabled'),false);
  ui.run('visual.children[3].children[0].onclick()');
  assert.equal(ui.run('visual.children[5].textContent'),'viewer');
  assert.equal(ui.run('visual.children[3].children[1].disabled'),true);
});
