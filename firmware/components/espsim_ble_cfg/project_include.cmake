# Copy custom partition tables into esp-idf-sys's generated CMake source dir
# before partition_table/CMakeLists.txt runs parttool.py.
configure_file("${CMAKE_CURRENT_LIST_DIR}/../../partitions.csv" "${CMAKE_SOURCE_DIR}/partitions.csv" COPYONLY)
configure_file("${CMAKE_CURRENT_LIST_DIR}/../../partitions_4mb.csv" "${CMAKE_SOURCE_DIR}/partitions_4mb.csv" COPYONLY)
