import { Navigate } from "react-router-dom";
import { useAuth } from "../context/useAuth";

function GuestRoute({ children }) {
  const { isAuthenticated, initializing } = useAuth();

  if (initializing) {
    return (
      <div className="login-container">
        <div className="login-box">
          <h1>Loading</h1>
          <p>Checking session status...</p>
        </div>
      </div>
    );
  }

  if (isAuthenticated) {
    return <Navigate to="/dashboard" replace />;
  }

  return children;
}

export default GuestRoute;
