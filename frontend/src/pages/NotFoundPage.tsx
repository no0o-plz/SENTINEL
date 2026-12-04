import { Link } from "react-router-dom";

import { Icon } from "../components/Icon";

export function NotFoundPage() {
  return (
    <div className="panel not-found">
      <p className="eyebrow">404</p>
      <h1>View not found</h1>
      <p>The requested workspace view does not exist.</p>
      <Link className="button button-primary" to="/">
        <Icon name="chevronLeft" size={16} />
        Return to overview
      </Link>
    </div>
  );
}
