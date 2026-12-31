/** The ways to test. The battery runs in the lab machine, the targeted campaign on a declared target.
 *  The others are drawn to be discussed. */
export type ModeId = "battery" | "config" | "targeted" | "combined" | "adaptive";
export type Steering = "none" | "both";

export interface Mode {
  id: ModeId;
  available: boolean;
  steering: Steering;
  /** What the person sets before the start. */
  scope: boolean;
  depth: boolean;
}

export const MODES: Mode[] = [
  { id: "battery", available: true, steering: "none", scope: false, depth: false },
  { id: "config", available: false, steering: "none", scope: false, depth: false },
  { id: "targeted", available: true, steering: "both", scope: true, depth: true },
  { id: "combined", available: false, steering: "both", scope: true, depth: false },
  { id: "adaptive", available: false, steering: "both", scope: true, depth: false },
];

export function modeOf(id: string | null): Mode {
  return MODES.find((mode) => mode.id === id) ?? MODES[0];
}
