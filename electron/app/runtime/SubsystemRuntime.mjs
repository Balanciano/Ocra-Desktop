export class SubsystemRuntime {
  constructor(name, source, operations) {
    if (!name || !Array.isArray(operations) || !operations.length) throw new Error('A subsystem runtime requires a name and operations');
    const duplicate = operations.find((operation, index) => operations.indexOf(operation) !== index);
    if (duplicate) throw new Error(`${name} declares duplicate operation ${duplicate}`);
    const missing = operations.filter(operation => !(operation in source));
    if (missing.length) throw new Error(`${name} runtime is missing operations: ${missing.join(', ')}`);
    this.name = name;
    this.operationNames = Object.freeze([...operations]);
    this.operations = Object.freeze(Object.fromEntries(operations.map(operation => [operation, source[operation]])));
    Object.freeze(this);
  }

  expose() {
    return this.operations;
  }
}

export function createSubsystemRuntime(name, source, operations) {
  return new SubsystemRuntime(name, source, operations);
}
