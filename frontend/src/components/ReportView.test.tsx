import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it } from "vitest";

import type { InvestigationReport } from "../api/types";
import { ReportView } from "./ReportView";

const report: InvestigationReport = {
  summary: '<img src=x onerror="alert(1)">',
  observed_facts: ["<script>alert(1)</script>"],
  interpretations: ["The model interpretation."],
  hypotheses: [],
  evidence_references: [],
  possible_techniques: [],
  recommendations: ["Review the linked evidence."],
  unknowns: [],
  knowledge_references: [],
};

describe("ReportView", () => {
  it("renders model output as text and labels it as advisory", () => {
    render(
      <MemoryRouter>
        <ReportView report={report} />
      </MemoryRouter>,
    );

    expect(screen.getByText("model output")).toBeInTheDocument();
    expect(
      screen.getByText(
        "Cross-check everything. The model doesn't know what it doesn't know. Linked evidence and raw telemetry are the ground truth — this isn't.",
      ),
    ).toBeInTheDocument();
    expect(screen.getByText('<img src=x onerror="alert(1)">')).toBeInTheDocument();
    expect(document.querySelector("img")).toBeNull();
    expect(document.querySelector("script")).toBeNull();
  });
});
