// Phase 1 discovery fixture (TypeScript)
export interface HealthStatus {
  status: string;
}

export function getStatus(): HealthStatus {
  return { status: "ok" };
}
