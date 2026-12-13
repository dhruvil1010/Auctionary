import axios from "axios";
import conf from "../conf/conf.js";

// A single axios instance used by all API calls.
// - baseURL points at the backend's /api/v1
// - withCredentials lets the browser send/receive the httpOnly refresh cookie
const api = axios.create({
  baseURL: conf.apiUrl,
  withCredentials: true,
});

let refreshPromise = null;

// Attach the access token (kept in localStorage, per the spec) to every request.
api.interceptors.request.use((config) => {
  const token = localStorage.getItem("accessToken");
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

// Refresh an expired access token once, then retry the original request.
api.interceptors.response.use(
  (response) => response,
  async (error) => {
    const originalRequest = error.config;

    if (
      error.response?.status !== 401 ||
      originalRequest?.skipRefresh ||
      originalRequest?.alreadyRetried ||
      ["/users/login", "/users/register"].includes(originalRequest?.url)
    ) {
      return Promise.reject(error);
    }

    originalRequest.alreadyRetried = true;

    try {
      if (!refreshPromise) {
        refreshPromise = api.post("/users/refresh-token", {}, { skipRefresh: true });
      }

      const refreshResponse = await refreshPromise;
      const accessToken = refreshResponse.data?.data?.accessToken;

      if (!accessToken) {
        throw new Error("Refresh response did not include an access token");
      }

      localStorage.setItem("accessToken", accessToken);
      originalRequest.headers.Authorization = `Bearer ${accessToken}`;
      return api(originalRequest);
    } catch (refreshError) {
      localStorage.removeItem("accessToken");
      localStorage.removeItem("refreshToken");

      if (window.location.pathname !== "/login") {
        window.location.assign("/login");
      }

      return Promise.reject(refreshError);
    } finally {
      refreshPromise = null;
    }
  }
);

export default api;
