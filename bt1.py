def get_current_user(token: str = Depends(oauth2_scheme)):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token",
        )

    username = payload.get("sub")
    if not username:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token",
        )

    user = USERS.get(username)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found",
        )

    if not user.get("is_active"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Inactive user",
        )

    return user

# Dòng code gây lỗi là payload = jwt.get_unverified_claims(token) và việc thiếu kiểm tra is_active của tài khoản. Hàm get_unverified_claims() không an toàn vì chỉ đọc dữ liệu token mà không kiểm tra chữ ký bí mật hay thời hạn exp, cho phép kẻ tấn công sửa sub để giả mạo tài khoản khác hoặc dùng lại token đã hết hạn
# test case:
# Test case 1 (Token hợp lệ): Gọi GET /users/me với token của alice. Kết quả mong đợi là 200 OK, kết quả thực tế là 200 OK
# Test case 2 (Token hết hạn): Tạo token hết hạn với GET /issue-token/alice?expired=true rồi gọi GET /users/me, kết quả mong đợi là 401 Unauthorized, kết quả thực tế là 200 OK
# Test case 3 (Tài khoản bị khóa): Tạo token cho bob với GET /issue-token/bob rồi gọi GET /users/me, kết quả mong đợi là 403 Forbidden, kết quả thực tế là 200 OK
