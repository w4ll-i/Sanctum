import { Component, type ReactNode } from "react";
import { strings } from "../i18n";

/** If the interface breaks, say so and offer to reload it, rather than leave an empty window. */
export class Safety extends Component<{ children: ReactNode }, { broken: boolean }> {
  state = { broken: false };
  static getDerivedStateFromError() { return { broken: true }; }
  render() {
    if (!this.state.broken) return this.props.children;
    const t = strings("auto");
    return <div className="empty" role="alert"><p>{t.broken}</p><button className="btn primary" onClick={() => location.reload()}>{t.reload}</button></div>;
  }
}
