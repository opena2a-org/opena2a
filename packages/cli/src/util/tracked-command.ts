/**
 * The command name a usage event carries.
 *
 * Commander hands the pre- and post-action hooks the command whose action
 * runs. For a command registered on the program that is the command the user
 * typed, and its name is what the event has always carried. For a command
 * nested under another (`benchmark run`) it is the leaf, `run`: a name that
 * says nothing about which command ran, and that a second nested `run` under
 * another command would share.
 *
 * The event names the top-level command instead, the ancestor registered on
 * the program, so every command line that starts `opena2a benchmark` is
 * counted as `benchmark` whether or not a subcommand follows. The program
 * itself, which has no parent, keeps its own name.
 */

/** The part of a Commander command this reads. */
export interface NamedCommand {
  name(): string;
  parent?: NamedCommand | null;
}

export function trackedCommandName(command: NamedCommand): string {
  let top = command;
  while (top.parent && top.parent.parent) top = top.parent;
  return top.name();
}
