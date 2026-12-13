cmake_minimum_required(VERSION 4.1)
project(untitled)

set(CMAKE_CXX_STANDARD 20)
include_directories(/opt/homebrew/include /usr/local/include)
link_directories(/opt/homebrew/lib /usr/local/lib)

add_executable(untitled main.cpp)
add_executable(fase2 fase2/main.cpp)
add_executable(fase3 fase3/main.cpp)
target_link_libraries(fase3 PRIVATE sodium)
