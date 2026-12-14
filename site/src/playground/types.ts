export interface SourceFile {
  path: string;
  text: string;
}

export interface PermissionEdit {
  path: string;
  object: string;
  verb: string;
  expected: string;
  replacement: string;
}

export interface Expression {
  op: string;
  text: string;
  label: string;
  children: Expression[];
}

export interface Permission {
  name: string;
  expression: Expression;
  source: {file: string; line: number};
}

export interface SpecObject {
  name: string;
  template: string | null;
  permissions: Permission[];
  policies: unknown[];
}

export interface Model {
  objects: SpecObject[];
  warnings: string[];
}

export interface Inspection {
  files: SourceFile[];
  model: Model | null;
  error: string | null;
  database: false;
}

export interface Example {
  id: string;
  title: string;
  path: string;
}

export interface WorkerRequest {
  id: number;
  files: SourceFile[];
  edit?: PermissionEdit | undefined;
}

export type WorkerResponse = {id: number; result: Inspection} | {id: number; error: string};
