class TreeItem {
  constructor() {
    this.command = undefined;
  }
}

class EventEmitter {
  constructor() {
    this.event = () => {};
  }
  fire() {}
}

class Range {
  constructor() {}
}

class WorkspaceEdit {
  replace() {}
}

const workspace = {
  getConfiguration() {
    return {
      get(_key, defaultValue) {
        return defaultValue;
      },
      update: async () => undefined,
    };
  },
};

const window = {
  showWarningMessage: async () => undefined,
  showInformationMessage: async () => undefined,
  showErrorMessage: async () => undefined,
  showQuickPick: async () => undefined,
  showInputBox: async () => undefined,
};

const commands = {
  executeCommand: async () => undefined,
};

module.exports = {
  TreeItem,
  EventEmitter,
  Range,
  WorkspaceEdit,
  ConfigurationTarget: { Workspace: 1 },
  ViewColumn: { One: 1 },
  TreeItemCollapsibleState: { Expanded: 1 },
  window,
  workspace,
  commands
};
