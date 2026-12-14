import { Navigate } from "react-router-dom";
import { useAuth } from "../context/useAuth";
import { getDefaultLandingRoute } from "../utils/adminAuth";

function GuestRoute({ children }) {
  const { isAuthenticated, initializing, user } = useAuth();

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
    return <Navigate to={getDefaultLandingRoute(user)} replace />;
  }

  return children;
}

export default GuestRoute;
