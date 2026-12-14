import init, {rewrite_permission, run} from '../../wasm/demesne_wasm.js';
import {compile, errorMessage} from './compile.ts';
import type {WorkerRequest, WorkerResponse} from './types.ts';

const ready = init({module_or_path: new URL('./wasm/demesne_wasm_bg.wasm', import.meta.url)});

function reply(response: WorkerResponse): void {
  postMessage(response);
}

addEventListener('message', async (event: MessageEvent<WorkerRequest>) => {
  const {id, files, edit} = event.data;
  try {
    await ready;
    reply({id, result: compile(run, rewrite_permission, files, edit)});
  } catch (error) {
    reply({id, error: errorMessage(error)});
  }
});
