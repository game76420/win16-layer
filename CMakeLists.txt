cmake_minimum_required(VERSION 3.16)
project(Win16Layer CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(Win16Layer src/main.cpp)
target_compile_definitions(Win16Layer PRIVATE UNICODE _UNICODE)
target_link_libraries(Win16Layer PRIVATE gdi32 user32 comdlg32 winmm shell32 advapi32 version ws2_32)
