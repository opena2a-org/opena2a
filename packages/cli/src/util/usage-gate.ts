/**
 * The CLI's own DO_NOT_TRACK switch for usage events.
 *
 * The usage SDK decides whether events are sent when `init` runs, and it is
 * a dependency: which version a user has is not something this CLI controls.
 * The one switch every SDK version reads is the variable OPENA2A_TELEMETRY.
 * So when DO_NOT_TRACK is set, the CLI starts the SDK with
 * OPENA2A_TELEMETRY=off for that call, whatever value the variable had, and
 * then puts the old value back. The SDK comes up off, sends nothing for the
 * rest of the process, and the variable the user set is as they left it.
 *
 * DO_NOT_TRACK itself is not changed, so it still reaches child tools.
 */

const ENV_USAGE = 'OPENA2A_TELEMETRY';
const ENV_DO_NOT_TRACK = 'DO_NOT_TRACK';

/** The fields of the SDK's status this file reads or sets. */
export interface UsageStatus {
  enabled: boolean;
  suppressedBy?: string;
}

/** The part of the usage SDK this file calls. */
export interface UsageSdk<Options, Status extends UsageStatus> {
  init(options: Options): Promise<void>;
  status(): Status;
  setOptOut(enabled: boolean): Status;
}

/** What the CLI prints the usage state from, and saves the choice with. */
export interface UsageState<Status> {
  status: () => Status;
  setOptOut: (enabled: boolean) => Status;
}

/**
 * True when DO_NOT_TRACK is set to anything but an explicit "no" value.
 * Unset, empty, "0", "false" and "no" read as false, in any letter case and
 * with spaces around them. The same rule as the SDK source.
 */
export function doNotTrack(env: NodeJS.ProcessEnv = process.env): boolean {
  const value = env[ENV_DO_NOT_TRACK];
  if (value === undefined) return false;
  const lower = value.trim().toLowerCase();
  if (lower === '') return false;
  return lower !== '0' && lower !== 'false' && lower !== 'no';
}

/**
 * Holds OPENA2A_TELEMETRY at "off" while at least one caller needs it, and
 * puts back what was there (a value, or no variable at all) when the last
 * one is done. Counting lets one hold begin before another has ended.
 */
function offHold(env: NodeJS.ProcessEnv): { begin: () => void; end: () => void } {
  let holds = 0;
  let wasSet = false;
  let before: string | undefined;
  return {
    begin(): void {
      if (holds === 0) {
        wasSet = ENV_USAGE in env;
        before = env[ENV_USAGE];
      }
      holds += 1;
      env[ENV_USAGE] = 'off';
    },
    end(): void {
      holds -= 1;
      if (holds > 0) return;
      if (wasSet) env[ENV_USAGE] = before;
      else delete env[ENV_USAGE];
    },
  };
}

/**
 * Start the usage SDK, off when DO_NOT_TRACK is set.
 *
 * With DO_NOT_TRACK set, `status` and `setOptOut` report
 * `enabled: false, suppressedBy: 'do-not-track'` whatever the SDK answers:
 * an SDK that does not know the variable would name OPENA2A_TELEMETRY, which
 * the user did not set, or give no reason at all. `setOptOut` still saves
 * the choice through the SDK. An SDK may copy that choice onto its running
 * session without reading the environment, so the SDK is started once more
 * with the off value before `setOptOut` returns to its caller.
 *
 * Without DO_NOT_TRACK this is `tele.init(options)` and the SDK's own two
 * functions.
 */
export async function startUsageTelemetry<Options, Status extends UsageStatus>(
  tele: UsageSdk<Options, Status>,
  options: Options,
  env: NodeJS.ProcessEnv = process.env,
): Promise<UsageState<Status>> {
  if (!doNotTrack(env)) {
    await tele.init(options);
    return { status: tele.status, setOptOut: tele.setOptOut };
  }

  const hold = offHold(env);
  const initOff = async (): Promise<void> => {
    hold.begin();
    try {
      await tele.init(options);
    } finally {
      hold.end();
    }
  };
  // The SDK's status types name 'do-not-track' among their reasons; the cast
  // says only that the two overwritten fields keep the SDK's other fields.
  const off = (status: Status): Status =>
    ({ ...status, enabled: false, suppressedBy: 'do-not-track' }) as Status;

  await initOff();

  return {
    status: () => off(tele.status()),
    setOptOut: (enabled: boolean) => {
      hold.begin();
      try {
        const saved = tele.setOptOut(enabled);
        // The choice is saved; a failure to start again is not the caller's.
        void initOff().catch(() => undefined);
        return off(saved);
      } finally {
        hold.end();
      }
    },
  };
}
