// Structural diff engine for comparing two Ollama Modelfiles in code review & CI.

import { parseModelfile, unescapeQuotedString } from "./parser.mjs";
import { estimateTokens } from "./spec.mjs";

function extractModelState(source) {
  const { directives } = parseModelfile(source);
  const state = {
    from: null,
    system: "",
    template: "",
    adapters: [],
    parameters: Object.create(null),
    stops: [],
    messagesCount: 0,
  };

  for (const dir of directives) {
    if (dir.keyword === "FROM") {
      state.from = dir.value.trim();
    } else if (dir.keyword === "SYSTEM") {
      state.system = dir.value;
    } else if (dir.keyword === "TEMPLATE") {
      state.template = dir.value;
    } else if (dir.keyword === "ADAPTER") {
      state.adapters.push(dir.value.trim());
    } else if (dir.keyword === "MESSAGE") {
      state.messagesCount++;
    } else if (dir.keyword === "PARAMETER") {
      let name = "";
      let val = "";
      if (dir.quoted === "triple") {
        name = dir.prefix.trim().toLowerCase();
        val = dir.value;
      } else {
        const raw = dir.rawValue.trim();
        const sp = raw.search(/\s/);
        if (sp !== -1) {
          name = raw.slice(0, sp).trim().toLowerCase();
          val = raw.slice(sp).trim();
          if (val.startsWith('"') && val.endsWith('"') && val.length >= 2) {
            val = unescapeQuotedString(val.slice(1, -1));
          }
        }
      }
      if (name === "stop") {
        state.stops.push(val);
      } else if (name) {
        state.parameters[name] = val;
      }
    }
  }

  return state;
}

export function diffModelfiles(oldSource, newSource, oldLabel = "old", newLabel = "new") {
  const a = extractModelState(oldSource);
  const b = extractModelState(newSource);
  const changes = [];

  if (a.from !== b.from) {
    changes.push({
      field: "FROM",
      impact: "breaking",
      before: a.from || "(none)",
      after: b.from || "(none)",
    });
  }

  if (a.template !== b.template) {
    changes.push({
      field: "TEMPLATE",
      impact: "high",
      before: a.template ? `${a.template.length} chars` : "(default)",
      after: b.template ? `${b.template.length} chars` : "(default)",
    });
  }

  const oldSysTok = estimateTokens(a.system);
  const newSysTok = estimateTokens(b.system);
  if (a.system !== b.system) {
    const delta = newSysTok - oldSysTok;
    const sign = delta >= 0 ? `+${delta}` : `${delta}`;
    changes.push({
      field: "SYSTEM",
      impact: "medium",
      before: `~${oldSysTok} tokens`,
      after: `~${newSysTok} tokens (${sign})`,
    });
  }

  const allParams = new Set([...Object.keys(a.parameters), ...Object.keys(b.parameters)]);
  for (const key of [...allParams].sort()) {
    const before = Object.prototype.hasOwnProperty.call(a.parameters, key) ? a.parameters[key] : "(default)";
    const after = Object.prototype.hasOwnProperty.call(b.parameters, key) ? b.parameters[key] : "(default)";
    if (before !== after) {
      changes.push({
        field: `PARAMETER ${key}`,
        impact: key === "num_ctx" || key === "temperature" ? "medium" : "low",
        before,
        after,
      });
    }
  }

  const oldStops = JSON.stringify([...a.stops].sort());
  const newStops = JSON.stringify([...b.stops].sort());
  if (oldStops !== newStops) {
    changes.push({
      field: "PARAMETER stop",
      impact: "high",
      before: a.stops.join(", ") || "(none)",
      after: b.stops.join(", ") || "(none)",
    });
  }

  const oldAdapters = JSON.stringify(a.adapters);
  const newAdapters = JSON.stringify(b.adapters);
  if (oldAdapters !== newAdapters) {
    changes.push({
      field: "ADAPTER",
      impact: "high",
      before: a.adapters.join(", ") || "(none)",
      after: b.adapters.join(", ") || "(none)",
    });
  }

  if (a.messagesCount !== b.messagesCount) {
    changes.push({
      field: "MESSAGE count",
      impact: "low",
      before: String(a.messagesCount),
      after: String(b.messagesCount),
    });
  }

  return {
    oldFile: oldLabel,
    newFile: newLabel,
    changed: changes.length > 0,
    systemTokenDelta: newSysTok - oldSysTok,
    changes,
  };
}
