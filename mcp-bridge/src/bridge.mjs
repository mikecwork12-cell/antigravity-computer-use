import { Runtime, HUMAN_STOP_REASONS } from '../../server/runtime.mjs';
import { call, content } from '../../server/desktop-tools.mjs';
import { classify, accessTier } from '../../server/policy.mjs';
import { VERSION } from '../../server/version.mjs';

const CONTROL_TOOLS = new Set(['stop_session', 'get_status']);
const DEFAULT_IMAGE_WIDTH = 1280;

export function compactArgs(value) {
  if (Array.isArray(value)) {
    return value.map((item) => compactArgs(item));
  }
  if (value && typeof value === 'object' && Object.getPrototypeOf(value) === Object.prototype) {
    const out = {};
    for (const [key, val] of Object.entries(value)) {
      if (val !== undefined) out[key] = compactArgs(val);
    }
    return out;
  }
  return value;
}

function clampWidth(value, fallback = DEFAULT_IMAGE_WIDTH) {
  if (!Number.isSafeInteger(value)) return fallback;
  return Math.min(1400, Math.max(100, value));
}

function buildObserveOption(args = {}) {
  return compactArgs({
    with_image: args.include_screenshot ?? true,
    max_width: clampWidth(args.max_width, DEFAULT_IMAGE_WIDTH),
    query: args.query,
    max_nodes: args.max_nodes,
    settle_ms: args.settle_ms,
  });
}

function enrichWindows(windows) {
  return (windows || []).map((win) => ({
    ...win,
    tier: classify(win).tier,
    access: accessTier(win) ?? 'blocked',
  }));
}

function errorResult(payload) {
  return {
    isError: true,
    content: [{ type: 'text', text: JSON.stringify(payload) }],
  };
}

export class DesktopBridge {
  constructor({ runtime = null, permissionMode = 'standalone' } = {}) {
    this.runtime = runtime ?? new Runtime({ permissionMode });
    this.busy = false;
    this.sessionHandle = null;
    this.prepared = false;
  }

  async prepare() {
    if (this.prepared) return;
    this.prepared = true;
    await this.runtime.prepare?.();
  }

  async close() {
    await this.runtime.close?.();
  }

  async ensureReady() {
    if (this.runtime.state === 'stopped' && HUMAN_STOP_REASONS.has(this.runtime.lastControlReason)) {
      return {
        blocked: true,
        result: {
          ok: false,
          stopped_by_human: true,
          stop_reason: this.runtime.lastControlReason,
          state: 'stopped',
          next_action: 'report_and_wait_for_human',
          error: {
            code: 'control_stopped',
            message: 'The human pressed Esc or Stop to halt computer use. Report what was done and wait for the human to ask again before resuming.',
          },
        },
      };
    }
    if (this.runtime.taskOpen === true && this.runtime.state !== 'stopped') {
      return { blocked: false };
    }
    const readyArgs = compactArgs({
      session_handle: this.sessionHandle ?? undefined,
    });
    const res = await call(this.runtime, 'computer_ready', readyArgs);
    if (typeof res?.session_handle === 'string' && res.session_handle) {
      this.sessionHandle = res.session_handle;
    }
    if (res?.ready === false) {
      return { blocked: true, result: { ok: false, ...res } };
    }
    return { blocked: false };
  }

  async invoke(toolName, rawArgs = {}) {
    await this.prepare();
    const args = rawArgs && typeof rawArgs === 'object' ? rawArgs : {};
    const isControl = CONTROL_TOOLS.has(toolName);

    if (!isControl && this.busy) {
      return errorResult({
        ok: false,
        error: {
          code: 'operation_pending',
          message: 'A desktop operation is already in progress. Call desktop tools sequentially.',
        },
      });
    }

    if (!isControl) this.busy = true;
    try {
      const reply = await this._dispatch(toolName, args);
      return reply;
    } catch (err) {
      const humanStop = !['get_status', 'stop_session', 'list_windows'].includes(toolName)
        ? await this.runtime.awaitHumanStopError?.(err).catch(() => null)
        : null;
      const payload = {
        ok: false,
        ...(err?.delivery_unknown === true ? { delivery_unknown: true } : {}),
        ...(err?.input_completed === true ? { input_completed: true } : {}),
        ...(err?.repeated_failure === true ? { repeated_failure: true } : {}),
        ...(humanStop || {}),
        error: {
          code: humanStop?.error?.code || err?.code || 'refused',
          message: humanStop?.error?.message || err?.message || String(err),
          ...(err?.hint ? { hint: err.hint } : {}),
        },
      };
      return errorResult(payload);
    } finally {
      if (!isControl) this.busy = false;
    }
  }

  async _dispatch(toolName, args) {
    switch (toolName) {
      case 'list_windows': {
        const res = await call(this.runtime, 'computer_apps', {
          include_hidden: Boolean(args.include_hidden),
        });
        return {
          content: [{ type: 'text', text: JSON.stringify({ windows: enrichWindows(res.windows) }) }],
        };
      }

      case 'get_status': {
        const res = await call(this.runtime, 'computer_status', {});
        return { content: content(res) };
      }

      case 'stop_session': {
        const res = await call(this.runtime, 'computer_stop', {});
        return { content: content(res) };
      }

      case 'end_session': {
        const res = await call(this.runtime, 'computer_end', {});
        if (typeof res?.session_handle === 'string' && res.session_handle) {
          this.sessionHandle = res.session_handle;
        }
        return { content: content(res) };
      }

      case 'get_screen_state': {
        const maxWidth = clampWidth(args.max_width, DEFAULT_IMAGE_WIDTH);
        const withImage = args.include_screenshot ?? true;
        const reason = args.reason || 'Inspect current window state and accessibility controls';

        if (args.hwnd != null) {
          const ready = await this.ensureReady();
          if (ready.blocked) return errorResult(ready.result);
          const snap = await call(
            this.runtime,
            'computer_snapshot',
            compactArgs({
              hwnd: args.hwnd,
              with_image: withImage,
              max_width: maxWidth,
              query: args.query,
              max_nodes: args.max_nodes ?? 120,
              settle_ms: args.settle_ms,
              zoom: args.zoom,
              reason,
            }),
          );
          return { content: content(snap) };
        }

        const listed = await call(this.runtime, 'computer_apps', { include_hidden: false });
        const windows = enrichWindows(listed.windows);
        const activeAny = windows.find((w) => w.foreground) ?? null;
        const candidate = windows.find(
          (w) =>
            w.foreground &&
            !w.minimized &&
            !w.hidden &&
            !w.other_desktop &&
            !w.fullscreen &&
            w.access !== 'blocked',
        );

        if (!candidate) {
          return {
            content: [
              {
                type: 'text',
                text: JSON.stringify({
                  windows,
                  active_window: activeAny,
                  snapshot_skipped_reason:
                    'No eligible non-blocked foreground window is available for automatic snapshot. Call get_screen_state with a specific hwnd from windows.',
                }),
              },
            ],
          };
        }

        const ready = await this.ensureReady();
        if (ready.blocked) {
          return errorResult({ windows, active_window: candidate, ...ready.result });
        }

        try {
          const snap = await call(
            this.runtime,
            'computer_snapshot',
            compactArgs({
              hwnd: candidate.hwnd,
              with_image: withImage,
              max_width: maxWidth,
              query: args.query,
              max_nodes: args.max_nodes ?? 120,
              settle_ms: args.settle_ms,
              reason,
            }),
          );
          return {
            content: content({
              windows,
              active_window: candidate,
              ...snap,
            }),
          };
        } catch (snapErr) {
          const humanStop = await this.runtime.awaitHumanStopError?.(snapErr).catch(() => null);
          if (humanStop || snapErr?.code === 'control_stopped') {
            throw snapErr;
          }
          return {
            content: [
              {
                type: 'text',
                text: JSON.stringify({
                  windows,
                  active_window: candidate,
                  snapshot_error: {
                    code: snapErr?.code || 'snapshot_failed',
                    message: snapErr?.message || String(snapErr),
                    ...(snapErr?.hint ? { hint: snapErr.hint } : {}),
                  },
                }),
              },
            ],
          };
        }
      }

      default:
        break;
    }

    // All action and wait tools require an active/ready session first.
    const ready = await this.ensureReady();
    if (ready.blocked) return errorResult(ready.result);

    let result;
    switch (toolName) {
      case 'click':
        result = await call(
          this.runtime,
          'computer_click',
          compactArgs({
            hwnd: args.hwnd,
            observation_id: args.observation_id,
            index: args.index,
            name: args.name,
            role: args.role,
            automation_id: args.automation_id,
            x: args.x,
            y: args.y,
            button: args.button,
            clicks: args.clicks,
            physical: args.physical,
            park_cursor: args.park_cursor,
            risk: args.risk,
            reason: args.reason,
            observe: buildObserveOption(args),
          }),
        );
        break;

      case 'double_click':
        result = await call(
          this.runtime,
          'computer_click',
          compactArgs({
            hwnd: args.hwnd,
            observation_id: args.observation_id,
            index: args.index,
            name: args.name,
            role: args.role,
            automation_id: args.automation_id,
            x: args.x,
            y: args.y,
            button: args.button ?? 'left',
            clicks: 2,
            physical: args.physical,
            park_cursor: args.park_cursor,
            risk: args.risk,
            reason: args.reason,
            observe: buildObserveOption(args),
          }),
        );
        break;

      case 'drag':
        result = await call(
          this.runtime,
          'computer_drag',
          compactArgs({
            hwnd: args.hwnd,
            observation_id: args.observation_id,
            from: args.from,
            to: args.to,
            points: args.points,
            steps: args.steps,
            button: args.button,
            risk: args.risk,
            reason: args.reason,
            observe: buildObserveOption(args),
          }),
        );
        break;

      case 'type_text':
        result = await call(
          this.runtime,
          'computer_type',
          compactArgs({
            hwnd: args.hwnd,
            observation_id: args.observation_id,
            text: args.text,
            index: args.index,
            name: args.name,
            role: args.role,
            automation_id: args.automation_id,
            x: args.x,
            y: args.y,
            risk: args.risk,
            reason: args.reason,
            observe: buildObserveOption(args),
          }),
        );
        break;

      case 'paste_text':
        result = await call(
          this.runtime,
          'computer_paste',
          compactArgs({
            hwnd: args.hwnd,
            observation_id: args.observation_id,
            text: args.text,
            index: args.index,
            name: args.name,
            role: args.role,
            automation_id: args.automation_id,
            x: args.x,
            y: args.y,
            risk: args.risk,
            reason: args.reason,
            observe: buildObserveOption(args),
          }),
        );
        break;

      case 'set_value':
        result = await call(
          this.runtime,
          'computer_set_value',
          compactArgs({
            hwnd: args.hwnd,
            observation_id: args.observation_id,
            index: args.index,
            name: args.name,
            role: args.role,
            automation_id: args.automation_id,
            text: args.text,
            value: args.value,
            risk: args.risk,
            reason: args.reason,
            observe: buildObserveOption(args),
          }),
        );
        break;

      case 'press_key':
        result = await call(
          this.runtime,
          'computer_key',
          compactArgs({
            hwnd: args.hwnd,
            observation_id: args.observation_id,
            keys: args.keys,
            index: args.index,
            name: args.name,
            role: args.role,
            automation_id: args.automation_id,
            risk: args.risk,
            reason: args.reason,
            observe: buildObserveOption(args),
          }),
        );
        break;

      case 'scroll':
        result = await call(
          this.runtime,
          'computer_scroll',
          compactArgs({
            hwnd: args.hwnd,
            observation_id: args.observation_id,
            amount: args.amount,
            horizontal: args.horizontal,
            into_view: args.into_view,
            index: args.index,
            name: args.name,
            role: args.role,
            automation_id: args.automation_id,
            x: args.x,
            y: args.y,
            risk: args.risk,
            reason: args.reason,
            observe: buildObserveOption(args),
          }),
        );
        break;

      case 'launch_app':
        result = await call(
          this.runtime,
          'computer_launch',
          compactArgs({
            app: args.app,
            args: args.args,
            observe: args.observe ?? true,
            reason: args.reason,
          }),
        );
        break;

      case 'focus_window':
        result = await call(
          this.runtime,
          'computer_focus',
          compactArgs({
            hwnd: args.hwnd,
            reason: args.reason,
            risk: args.risk,
          }),
        );
        break;

      case 'window_state':
        result = await call(
          this.runtime,
          'computer_window_state',
          compactArgs({
            hwnd: args.hwnd,
            state: args.state,
            reason: args.reason,
            risk: args.risk,
            observe: args.state === 'minimize' ? undefined : buildObserveOption(args),
          }),
        );
        break;

      case 'file_dialog':
        result = await call(
          this.runtime,
          'computer_file_dialog',
          compactArgs({
            hwnd: args.hwnd,
            observation_id: args.observation_id,
            path: args.path,
            action: args.action,
            entry_method: args.entry_method,
            reason: args.reason,
            observe: buildObserveOption(args),
          }),
        );
        break;

      case 'wait_for_text':
        result = await call(
          this.runtime,
          'computer_wait',
          compactArgs({
            hwnd: args.hwnd,
            until: args.until,
            until_gone: args.until_gone,
            abort_on: args.abort_on,
            timeout_ms: args.timeout_ms,
            query: args.query,
            with_image: args.include_screenshot ?? true,
            reason: args.reason,
          }),
        );
        break;

      case 'run_batch':
        result = await call(
          this.runtime,
          'computer_run',
          compactArgs({
            hwnd: args.hwnd,
            observation_id: args.observation_id,
            steps: args.steps,
            images: args.images ?? 'last',
            reason: args.reason,
          }),
        );
        break;

      default:
        throw Object.assign(new Error(`Unknown bridge tool: ${toolName}`), {
          code: 'unknown_tool',
        });
    }

    return {
      ...(result?.ok === false ? { isError: true } : {}),
      content: content(result),
    };
  }
}

export { VERSION };
