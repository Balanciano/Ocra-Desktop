export class ServiceBoundary {
  constructor(name, operations, requiredOperations) {
    this.name = name;
    const source = operations && typeof operations === 'object' ? operations : {};
    const missing = requiredOperations.filter(operation => !(operation in source) || source[operation] == null);
    if (missing.length) throw new Error(`${name} service is missing: ${missing.join(', ')}`);
    const extra = Object.keys(source).filter(operation => !requiredOperations.includes(operation));
    if (extra.length) throw new Error(`${name} service has undeclared operations: ${extra.join(', ')}`);
    this.operations = Object.freeze({ ...source });
    Object.freeze(this);
  }

  expose() {
    return this.operations;
  }
}
